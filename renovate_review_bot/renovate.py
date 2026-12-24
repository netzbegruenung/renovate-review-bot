'''Parsing of Renovate pull requests.'''

import dataclasses
import re
import urllib.parse

from .sources import SourceRepo

COMPARE_URL_RE = re.compile(
  r'https?://(?:redirect\.)?github\.com/([\w.-]+/[\w.-]+)/compare/([^\s)\]]+?)\.\.\.([^\s)\]]+)',
  re.IGNORECASE,
)
DIGEST_UPDATE_TYPES = {'digest', 'pindigest', 'pin digest'}
GENERIC_NAMES = {
  'action', 'actions', 'api', 'app', 'base', 'client', 'core', 'docker', 'hooks', 'image', 'library',
  'release', 'server', 'tools', 'web',
}


@dataclasses.dataclass(frozen=True)
class Update:
  '''One row of the update table in the PR body.'''

  name: str
  source_repo: SourceRepo | None = None
  update_type: str = ''
  datasource: str = ''
  old: str | None = None
  new: str | None = None

  @property
  def is_digest(self):
    return self.update_type in DIGEST_UPDATE_TYPES


def is_renovate_pr(pr, branch_prefix):
  return pr.get('head', {}).get('ref', '').startswith(branch_prefix)


def product_names(name, repo=None):
  '''Names the product of a package may have, e.g. "RocketChat/Rocket.Chat" -> Rocket.Chat, RocketChat.'''
  candidates = [name.split('/')[-1]]
  if repo:
    owner, repo_name = repo.path.split('/')[0], repo.path.split('/')[-1]
    candidates.append(repo_name)
    if re.sub(r'\W', '', owner).lower() == re.sub(r'\W', '', repo_name).lower():
      candidates.append(owner)
  names = []
  for candidate in candidates:
    shortened = re.sub(r'[-_](server|docker|ce|oss|community|app|core)$', '', candidate, flags=re.IGNORECASE)
    for term in (candidate, shortened):
      if len(term) >= 3 and term.lower() not in GENERIC_NAMES and term.lower() not in map(str.lower, names):
        names.append(term)
  return names


def parse_updates(body):
  '''Parse the update table that Renovate puts at the top of every PR body.'''
  return [_update_from_row(row) for row in _table_rows(body)]


def compare_tags(text, repo):
  '''(base, head) tag pairs from GitHub compare links of the given repository.'''
  return [
    (urllib.parse.unquote(base), urllib.parse.unquote(head))
    for match_repo, base, head in COMPARE_URL_RE.findall(text or '')
    if match_repo.lower() == repo.lower()
  ]


def detect_datasource(repository, name):
  '''Guess the datasource from our repository when the PR table has no Datasource column.'''
  for _, _, text in repository.grep(f'depName={name}', max_results=5):
    match = re.search(r'datasource=(\S+)', text)
    if match:
      return match.group(1).lower()
  image_pattern = r'image:\s*["\']?' + re.escape(name) + r'[:@"\'\s]'
  if repository.grep(image_pattern, regex=True, max_results=1):
    return 'docker'
  if repository.grep(f'github.com/{name}', path='.pre-commit-config.yaml', max_results=1):
    return 'github-tags'
  return 'unknown'


def _clean(cell):
  return re.sub(r'[*`]', '', cell).strip()


def _table_rows(body):
  '''Rows of Markdown tables with "Package" and "Change" columns as {lowercase column: cell}.'''
  header = None
  for raw_line in (body or '').splitlines():
    line = raw_line.strip()
    if not line.startswith('|'):
      header = None
      continue
    cells = [cell.strip() for cell in line.strip('|').split('|')]
    if header is None:
      columns = [_clean(cell).lower() for cell in cells]
      if 'package' in columns and 'change' in columns:
        header = columns
      continue
    is_separator = all(re.fullmatch(r':?-+:?', cell) for cell in cells if cell)
    if is_separator or len(cells) != len(header):
      continue
    yield dict(zip(header, cells))


def _update_from_row(row):
  package_cell = row.get('package', '')
  name_match = re.search(r'\[([^\]]+)\]', package_cell)
  name = (name_match.group(1) if name_match else package_cell).strip('` ')
  source_link = re.search(r'\[source\]\((https?://[^)\s]+)\)', package_cell)
  links = ([source_link.group(1)] if source_link else []) + re.findall(r'\]\((https?://[^)\s]+)\)', package_cell)
  change = row.get('change', '')
  versions = re.findall(r'`([^`]+)`', change) or [part.strip() for part in re.split(r'->|→', change) if part.strip()]
  return Update(
    name=name,
    source_repo=next(filter(None, map(SourceRepo.from_url, links)), None),
    update_type=_clean(row.get('update', '')).lower(),
    datasource=_clean(row.get('datasource', '')).lower(),
    old=versions[0] if len(versions) >= 2 else None,
    new=versions[-1] if versions else None,
  )
