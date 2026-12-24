'''Source repositories of updated packages on GitHub, GitLab and Codeberg, and their issues and pull requests.'''

import dataclasses
import re
import urllib.parse

from .api import JsonApi

GITHUB = 'github.com'
GITLAB = 'gitlab.com'
CODEBERG = 'codeberg.org'
ALL_HOSTS = (GITHUB, GITLAB, CODEBERG)

MAX_COMMENTS = 10
SOURCE_URL_RE = re.compile(r'https?://(?:redirect\.)?(github\.com|gitlab\.com|codeberg\.org)/([^\s)\]>"\'<?#]+)',
                           re.IGNORECASE)
SEGMENT_RE = re.compile(r'[\w.-]+')
# Path segments that end a GitLab project path in URLs without the "/-/" separator
GITLAB_ROUTES = {'issues', 'merge_requests', 'work_items', 'tree', 'blob', 'releases', 'tags', 'commit', 'commits',
                 'compare'}
# Path part of issue and pull request links per host, and whether it is a pull request
ISSUE_LINKS = {
  GITHUB: (r'/(issues|pull)/(\d+)', {'pull'}),
  GITLAB: (r'/(?:-/)?(issues|merge_requests|work_items)/(\d+)', {'merge_requests'}),
  CODEBERG: (r'/(issues|pulls)/(\d+)', {'pulls'}),
}


@dataclasses.dataclass(frozen=True)
class SourceRepo:
  host: str
  path: str  # owner/name, on GitLab also group/subgroup/name

  @classmethod
  def from_url(cls, url):
    '''The repository of a URL on a supported host, None for other URLs.'''
    match = SOURCE_URL_RE.match(url or '')
    if not match:
      return None
    host = match.group(1).lower()
    segments = [segment for segment in match.group(2).split('/') if segment]
    if host == GITLAB:
      end = next((i for i, segment in enumerate(segments) if segment == '-' or segment in GITLAB_ROUTES), None)
      segments = segments[:end]
    else:
      segments = segments[:2]
    if len(segments) < 2 or not all(SEGMENT_RE.fullmatch(segment) for segment in segments):
      return None
    segments[-1] = re.sub(r'\.git$', '', segments[-1])
    return cls(host, '/'.join(segments))

  @property
  def is_github(self):
    return self.host == GITHUB

  @property
  def name(self):
    '''owner/name on GitHub, host/path elsewhere.'''
    return self.path if self.is_github else f'{self.host}/{self.path}'

  @property
  def url(self):
    return f'https://{self.host}/{self.path}'


@dataclasses.dataclass(frozen=True)
class IssueRef:
  repo: SourceRepo
  number: int
  pull_request: bool = False

  @property
  def label(self):
    marker = '!' if self.pull_request and self.repo.host == GITLAB else '#'
    return f'{self.repo.name}{marker}{self.number}'


@dataclasses.dataclass(frozen=True)
class Issue:
  title: str
  state: str
  labels: list
  body: str
  comments: list = dataclasses.field(default_factory=list)  # (author, text)


def linked_issues(repo, texts):
  '''References to issues and pull requests of the repository in the texts, in order of appearance.'''
  path_pattern, pull_parts = ISSUE_LINKS[repo.host]
  pattern = re.compile(rf'{re.escape(repo.host)}/{re.escape(repo.path)}{path_pattern}', re.IGNORECASE)
  refs = {}
  for text in texts:
    for part, number in pattern.findall(text or ''):
      ref = IssueRef(repo, int(number), part.lower() in pull_parts)
      refs.setdefault((ref.pull_request, ref.number), ref)
  return list(refs.values())


class IssueSources:
  '''Fetches issues and pull requests (merge requests on GitLab) from the supported hosts.'''

  def __init__(self, github, gitlab_token='', codeberg_token=''):
    self.github = github
    # GitLab only shows comments with a token.
    self.gitlab = JsonApi('GitLab', 'https://gitlab.com/api/v4', {'PRIVATE-TOKEN': gitlab_token} if gitlab_token else {},
                          quiet_statuses=() if gitlab_token else (401,))
    self.codeberg = JsonApi('Codeberg', 'https://codeberg.org/api/v1',
                            {'Authorization': f'token {codeberg_token}'} if codeberg_token else {})

  def fetch(self, ref, with_comments=False):
    '''The issue or pull request, None if it does not exist or the request failed.'''
    fetch = {GITHUB: self._github, GITLAB: self._gitlab, CODEBERG: self._codeberg}[ref.repo.host]
    return fetch(ref, with_comments)

  def _github(self, ref, with_comments):
    path = f'/repos/{ref.repo.path}/issues/{ref.number}'
    issue = self.github.get(path)
    if not issue:
      return None
    comments = []
    if with_comments:
      comments = [((comment.get('user') or {}).get('login', ''), comment.get('body') or '')
                  for comment in self.github.get(f'{path}/comments', {'per_page': MAX_COMMENTS}) or []]
    return Issue(issue.get('title', ''), issue.get('state', ''), [label['name'] for label in issue.get('labels', [])],
                 issue.get('body') or '', comments)

  def _gitlab(self, ref, with_comments):
    kind = 'merge_requests' if ref.pull_request else 'issues'
    path = f'/projects/{urllib.parse.quote(ref.repo.path, safe="")}/{kind}/{ref.number}'
    issue = self.gitlab.get(path)
    if not issue:
      return None
    comments = []
    if with_comments:
      notes = self.gitlab.get(f'{path}/notes', {'per_page': MAX_COMMENTS, 'sort': 'asc'}) or []
      comments = [((note.get('author') or {}).get('username', ''), note.get('body') or '')
                  for note in notes if not note.get('system')]
    return Issue(issue.get('title', ''), issue.get('state', ''), list(issue.get('labels') or []),
                 issue.get('description') or '', comments)

  def _codeberg(self, ref, with_comments):
    path = f'/repos/{ref.repo.path}/issues/{ref.number}'
    issue = self.codeberg.get(path)
    if not issue:
      return None
    comments = []
    if with_comments:
      comments = [((comment.get('user') or {}).get('login', ''), comment.get('body') or '')
                  for comment in self.codeberg.get(f'{path}/comments', {'limit': MAX_COMMENTS}) or []]
    return Issue(issue.get('title', ''), issue.get('state', ''), [label['name'] for label in issue.get('labels', [])],
                 issue.get('body') or '', comments)
