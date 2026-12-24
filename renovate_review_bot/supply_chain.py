'''Supply-chain checks of a release against its GitHub repository.

Each check compares the new release with the previous one, because a compromised release usually differs from the
project's normal release process: a tag that is on no branch, a new releaser, missing signatures, ...
'''

import dataclasses
import datetime
import re
import urllib.parse

from .findings import HARD, INFO, MEDIUM, SOFT
from .renovate import compare_tags
from .util import now_utc, parse_time
from .versions import strip_version_prefix

YOUNG_RELEASE_HOURS = 24
MANY_AUTHORS = 10
MAX_AUTHOR_CHECKS = 50
MAX_BRANCH_CANDIDATES = 5
GITHUB_COMPARE_MAX_FILES = 300
BOT_LOGINS = {'Copilot', 'web-flow'}

SENSITIVE_FILE_RE = re.compile(
  r'(^|/)(\.github/workflows/|\.github/actions/|\.gitlab-ci|\.woodpecker|Jenkinsfile|Dockerfile|Containerfile'
  r'|docker-entrypoint|entrypoint\.sh|setup\.py|setup\.cfg|pyproject\.toml|package\.json|\.npmrc'
  r'|install[\w.-]*\.sh|Makefile|\.goreleaser|build\.gradle|pom\.xml|composer\.json)',
  re.IGNORECASE,
)
BINARY_FILE_RE = re.compile(
  r'\.(7z|a|bin|bz2|class|dll|dylib|exe|gz|jar|lzma|node|o|pyc|so|tar|tgz|wasm|whl|xz|zip|zst)$',
  re.IGNORECASE,
)
PROVENANCE_ASSET_RE = re.compile(
  r'\.(sig|asc|pem|sigstore|sigstore\.json|intoto\.jsonl|bundle)$|provenance|attestation|sbom',
  re.IGNORECASE,
)


@dataclasses.dataclass(frozen=True)
class Tag:
  name: str
  sha: str  # commit the tag points to
  tag_object: dict | None  # annotated tags only

  @property
  def signed(self):
    return bool(((self.tag_object or {}).get('verification') or {}).get('verified'))

  @property
  def tagger_date(self):
    return parse_time(((self.tag_object or {}).get('tagger') or {}).get('date'))


def resolve_tag(github, repo, version, hints):
  '''Find the tag of a version, trying the hints (tags from compare links) first.'''
  candidates = list(hints)
  for value in (version, f'v{version}', version.split('-')[0], f'v{version.split("-")[0]}'):
    if value not in candidates:
      candidates.append(value)
  for name in candidates:
    ref = github.get(f'/repos/{repo}/git/ref/tags/{urllib.parse.quote(name, safe="")}')
    if not isinstance(ref, dict) or not ref.get('object'):
      continue
    target = ref['object']
    tag_object = None
    if target.get('type') == 'tag':
      tag_object = github.get(f'/repos/{repo}/git/tags/{target["sha"]}')
      target = (tag_object or {}).get('object', {})
    if target.get('type') == 'commit':
      return Tag(name, target['sha'], tag_object)
  return None


def branch_containing(github, repo, sha, default_branch, version):
  '''The default branch or a release branch that contains the commit, None if none of the checked ones does.'''
  if _contains(github, repo, default_branch, sha):
    return default_branch
  branches = github.get(f'/repos/{repo}/branches', {'per_page': 100}) or []
  major_minor = '.'.join(strip_version_prefix(version).split('.')[:2])
  candidates = [
    branch['name'] for branch in branches
    if branch['name'] != default_branch
    and ((major_minor and major_minor in branch['name'])
         or re.search(r'release|stable|lts|maint', branch['name'], re.IGNORECASE))
  ]
  return next((name for name in candidates[:MAX_BRANCH_CANDIDATES] if _contains(github, repo, name, sha)), None)


def _contains(github, repo, branch, sha):
  comparison = github.get(f'/repos/{repo}/compare/{branch}...{sha}')
  return bool(comparison) and comparison.get('status') in ('identical', 'behind')


def _commit_date(commit):
  return ((commit or {}).get('commit', {}).get('committer') or {}).get('date')


def _commit_verified(commit):
  return ((commit or {}).get('commit', {}).get('verification') or {}).get('verified')


class SourceCheck:
  '''Checks of one update against its GitHub repository, recorded in `findings`.

  known: tag and commit of the same version recorded at the first check, to detect withdrawn or moved releases.
  '''

  def __init__(self, github, findings, update, repo, pr_body, known=None):
    self.github = github
    self.findings = findings
    self.update = update
    self.repo = repo
    self.pr_body = pr_body
    self.known = known
    self.errors_before = github.errors
    self.default_branch = 'main'

  def run(self):
    '''Run all checks, return the commit SHAs of the old and the new tag (None if unknown).'''
    meta = self._get('')
    if not meta:
      reason = 'GitHub API unavailable' if self._failed() else f'GitHub repository {self.repo} not found'
      self.findings.add(INFO, 'no-repo', f'{reason}, supply-chain checks skipped')
      return None, None
    self.default_branch = meta.get('default_branch', 'main')

    new_tag, old_tag = self._resolve_tags()
    if not new_tag:
      self._report_missing_tag()
      return None, None
    self.findings.checked = True
    self.findings.facts['new_tag'] = new_tag.name
    if self.known and self.known['sha'] != new_tag.sha:
      self.findings.add(HARD, 'retagged', f'Tag {new_tag.name} pointed to {self.known["sha"][:12]} at an earlier check '
                        f'and now points to {new_tag.sha[:12]}')

    new_commit = self._get(f'/commits/{new_tag.sha}') or {}
    old_commit = self._get(f'/commits/{old_tag.sha}') if old_tag else None
    release, old_release = self._check_release(new_tag, old_tag, new_commit)
    self._check_branch(new_tag, old_tag)
    self._check_moved_tag(new_tag, new_commit, release)
    self._check_releaser(release)
    self._check_signatures(new_tag, old_tag, new_commit, old_commit)
    self._check_provenance(release, old_release)
    if old_tag:
      self._check_changes(old_tag, new_tag, _commit_date(old_commit))

    if self._failed():
      self.findings.add(INFO, 'incomplete', 'Some GitHub requests failed, the checks are incomplete (see the CI log)')
    return (old_tag.sha if old_tag else None), new_tag.sha

  def _get(self, path, params=None):
    return self.github.get(f'/repos/{self.repo}{path}', params)

  def _failed(self, errors_before=None):
    return self.github.failed_since(self.errors_before if errors_before is None else errors_before)

  def _release(self, tag):
    return self._get(f'/releases/tags/{urllib.parse.quote(tag.name, safe="")}')

  def _resolve_tags(self):
    pairs = compare_tags(self.pr_body, self.repo)
    new_version = strip_version_prefix(self.update.new)
    old_version = strip_version_prefix(self.update.old or '')
    new_hints = [head for _, head in pairs if strip_version_prefix(head) == new_version]
    old_hints = [base for base, _ in pairs if strip_version_prefix(base) == old_version]
    new_tag = resolve_tag(self.github, self.repo, self.update.new, new_hints)
    old_tag = resolve_tag(self.github, self.repo, self.update.old, old_hints) if self.update.old else None
    return new_tag, old_tag

  def _report_missing_tag(self):
    if self._failed():
      self.findings.add(INFO, 'no-tag', 'GitHub API unavailable, supply-chain checks skipped')
    elif self.known:
      self.findings.release_record = self.known
      self.findings.add(HARD, 'pulled', f'Tag {self.known["tag"]} existed at an earlier check and is gone now, '
                        'the release may have been withdrawn')
    else:
      # Docker images are often built from untagged commits.
      level = INFO if self.findings.facts.get('datasource') == 'docker' else MEDIUM
      self.findings.add(level, 'no-tag', f'No git tag for {self.update.new} found in {self.repo}')

  def _check_release(self, new_tag, old_tag, new_commit):
    '''Record the release, its age and notes and detect a withdrawn release. Returns (release, old release).'''
    errors_before = self.github.errors
    release = self._release(new_tag)
    if self.known and self.known.get('release') and not release and not self._failed(errors_before):
      self.findings.add(HARD, 'pulled', f'The GitHub release {new_tag.name} existed at an earlier check and is gone now')
    first = self.known or {'tag': new_tag.name, 'sha': new_tag.sha}
    self.findings.release_record = {
      'version': self.update.new, 'tag': first['tag'], 'sha': first['sha'],
      'release': bool(release or first.get('release')),
    }
    old_release = self._release(old_tag) if old_tag else None

    published = parse_time((release or {}).get('published_at')) or parse_time(_commit_date(new_commit))
    if published:
      hours = (now_utc() - published).total_seconds() / 3600
      self.findings.age_hours = hours
      self.findings.facts['released'] = f'{published:%Y-%m-%d %H:%M} UTC'
      if hours < YOUNG_RELEASE_HOURS:
        self.findings.add(SOFT, 'young',
                          f'Released less than {YOUNG_RELEASE_HOURS} h ago, too new for compromises to be reported')
    if release:
      self.findings.release_notes = release.get('body') or ''
      if not self.findings.release_notes.strip() and old_release and (old_release.get('body') or '').strip():
        self.findings.add(INFO, 'empty-notes', 'Release notes are empty, the previous release had notes')
    return release, old_release

  def _check_branch(self, new_tag, old_tag):
    '''The tag must be reachable from the default branch or a release branch.'''
    new_branch = branch_containing(self.github, self.repo, new_tag.sha, self.default_branch, self.update.new)
    if new_branch:
      self.findings.facts['branch'] = new_branch
      return
    old_branch = None
    if old_tag:
      old_branch = branch_containing(self.github, self.repo, old_tag.sha, self.default_branch, self.update.old)
    if old_branch or not old_tag:
      self.findings.add(MEDIUM, 'not-on-branch', f'Tag {new_tag.name} points to a commit that is on neither '
                        f'{self.default_branch} nor a release branch')
    else:
      self.findings.add(INFO, 'not-on-branch', 'Tag is not on a checked branch, same as the previous release')

  def _check_moved_tag(self, new_tag, new_commit, release):
    '''A commit or tag newer than the release means the tag was moved after publishing.'''
    release_date = parse_time((release or {}).get('published_at'))
    if not release_date:
      return
    for label, date in (('commit', parse_time(_commit_date(new_commit))), ('tag', new_tag.tagger_date)):
      if date and date > release_date + datetime.timedelta(hours=1):
        self.findings.add(MEDIUM, f'moved-{label}',
                          f'The {label} of {new_tag.name} is newer than the release ({date:%Y-%m-%d %H:%M} UTC), '
                          'the tag may have been moved')

  def _check_releaser(self, release):
    if not (release and release.get('author')):
      return
    releaser = release['author'].get('login', '')
    previous = [
      item for item in self._get('/releases', {'per_page': 20}) or []
      if item.get('id') != release.get('id') and not item.get('draft')
    ]
    previous_authors = {(item.get('author') or {}).get('login') for item in previous}
    self.findings.facts['releaser'] = releaser
    if len(previous) >= 3 and releaser not in previous_authors:
      self.findings.add(MEDIUM, 'new-releaser',
                        f'Published by {releaser}, who published none of the previous {len(previous)} releases')

  def _check_signatures(self, new_tag, old_tag, new_commit, old_commit):
    if old_commit and _commit_verified(old_commit) and not _commit_verified(new_commit):
      self.findings.add(MEDIUM, 'unsigned-commit', 'The previous release commit was signed, the new one is not')
    if old_tag and old_tag.signed and not new_tag.signed:
      self.findings.add(MEDIUM, 'unsigned-tag', 'The previous tag was signed, the new one is not')

  def _check_provenance(self, release, old_release):
    if not (release and old_release):
      return
    old_provenance = [a['name'] for a in old_release.get('assets', []) if PROVENANCE_ASSET_RE.search(a['name'])]
    new_provenance = [a['name'] for a in release.get('assets', []) if PROVENANCE_ASSET_RE.search(a['name'])]
    if old_provenance and not new_provenance:
      self.findings.add(MEDIUM, 'no-provenance', f'The previous release had signatures or provenance '
                        f'({", ".join(old_provenance[:3])}), the new one has none')

  def _check_changes(self, old_tag, new_tag, old_date):
    '''Inspect the commits and files between the two tags.'''
    comparison = self._get(f'/compare/{old_tag.sha}...{new_tag.sha}')
    if not comparison:
      return
    commits = comparison.get('commits', [])
    files = comparison.get('files', [])
    self.findings.facts['commits'] = comparison.get('total_commits', len(commits))
    truncated = len(files) >= GITHUB_COMPARE_MAX_FILES
    self.findings.facts['files'] = f'{GITHUB_COMPARE_MAX_FILES}+' if truncated else len(files)
    if comparison.get('status') == 'behind':
      self.findings.add(MEDIUM, 'behind', f'{new_tag.name} is older than {old_tag.name} in the git history')
    sensitive = sorted({f['filename'] for f in files if SENSITIVE_FILE_RE.search(f['filename'])})
    # Large comparisons omit the diff stats of text files too, so only the file name is reliable there.
    binaries = sorted({
      f['filename'] for f in files
      if f.get('status') in ('added', 'modified') and (
        BINARY_FILE_RE.search(f['filename']) or (not truncated and f.get('changes', 0) == 0 and 'patch' not in f))
    })
    if sensitive:
      self.findings.add(INFO, 'sensitive-files', f'Build, CI or install files changed: {", ".join(sensitive[:6])}')
    if binaries:
      self.findings.add(INFO, 'binaries', f'Binary files changed: {", ".join(binaries[:6])}')
    self._check_newcomers(commits, old_date)

  def _check_newcomers(self, commits, old_date):
    '''Flag first-time contributors whose own commits touch build, CI or install files.

    A sneaked-in compromise is a small release; with MANY_AUTHORS or more, newcomers are ordinary community work and
    the finding is only informative.
    '''
    if not old_date:
      return
    commits_by_login = {}
    for commit in commits:
      login = (commit.get('author') or {}).get('login', '')
      if login and not login.endswith('[bot]') and login not in BOT_LOGINS:
        commits_by_login.setdefault(login, []).append(commit['sha'])
    checked = sorted(commits_by_login)[:MAX_AUTHOR_CHECKS]
    newcomers = [
      login for login in checked
      if self._get('/commits', {'author': login, 'until': old_date, 'per_page': 1}) == []
    ]
    if not newcomers:
      return
    self.findings.facts['first_time_contributors'] = newcomers
    level = INFO if len(commits_by_login) >= MANY_AUTHORS else MEDIUM
    share = f'{len(newcomers)} of {len(checked)} authors are new'
    if len(checked) < len(commits_by_login):
      share = f'{len(newcomers)} of the {len(checked)} checked authors are new, {len(commits_by_login)} in total'
    for login in newcomers:
      touched = set()
      for sha in commits_by_login[login][:3]:
        commit = self._get(f'/commits/{sha}') or {}
        touched.update(f['filename'] for f in commit.get('files', []) if SENSITIVE_FILE_RE.search(f['filename']))
      if touched:
        self.findings.add(level, f'newcomer-sensitive-{login}',
                          f'First-time contributor {login} ({share}) changed build, CI or install files: '
                          f'{", ".join(sorted(touched)[:4])}')
