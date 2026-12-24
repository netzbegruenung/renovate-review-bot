'''Forgejo REST client for the repository of the pipeline.'''

import functools

import requests

from .util import warn

PAGE_SIZE = 50
MAX_PAGES = 20


class Forgejo:
  '''Failed requests are logged and return None (or an empty result).'''

  def __init__(self, base_url, owner, repo, token):
    self.api = f'{base_url.rstrip("/")}/api/v1'
    self.repo_path = f'/repos/{owner}/{repo}'
    self.session = requests.Session()
    self.session.headers['Authorization'] = f'token {token}'

  @functools.cached_property
  def login(self):
    '''Account of the token, None if the token lacks the optional read:user scope.'''
    user = self._request('GET', '/user', quiet_statuses=(403,))
    return user.get('login') if isinstance(user, dict) else None

  def pull_request(self, number):
    return self._request('GET', f'{self.repo_path}/pulls/{number}')

  def open_pull_requests(self):
    return self._get_all(f'{self.repo_path}/pulls', {'state': 'open'})

  def changed_files(self, number):
    return [item.get('filename', '') for item in self._get_all(f'{self.repo_path}/pulls/{number}/files')]

  def comments(self, number):
    return self._get_all(f'{self.repo_path}/issues/{number}/comments')

  def create_comment(self, number, body):
    return bool(self._request('POST', f'{self.repo_path}/issues/{number}/comments', json={'body': body}))

  def update_comment(self, comment_id, body):
    return bool(self._request('PATCH', f'{self.repo_path}/issues/comments/{comment_id}', json={'body': body}))

  def add_labels(self, number, names):
    '''Add repository or organisation labels by name, return the names of all labels on the PR afterwards.'''
    result = self._request('POST', f'{self.repo_path}/issues/{number}/labels', json={'labels': names})
    return {label.get('name') for label in result} if isinstance(result, list) else set()

  def remove_label(self, number, label_id):
    return bool(self._request('DELETE', f'{self.repo_path}/issues/{number}/labels/{label_id}'))

  def label_events(self, number, name):
    '''Timeline events that added (body "1") or removed the label.'''
    return [
      event for event in self._get_all(f'{self.repo_path}/issues/{number}/timeline')
      if event.get('type') == 'label' and (event.get('label') or {}).get('name') == name
    ]

  def _request(self, method, path, quiet_statuses=(), **kwargs):
    try:
      response = self.session.request(method, f'{self.api}{path}', timeout=30, **kwargs)
    except requests.RequestException as exc:
      warn(f'Forgejo {method} {path} failed: {exc}')
      return None
    if response.status_code in quiet_statuses:
      return None
    if response.status_code not in (200, 201, 204):
      warn(f'Forgejo {method} {path} returned HTTP {response.status_code}: {response.text[:200]}')
      return None
    return response.json() if response.content else True

  def _get_all(self, path, params=None):
    items = []
    for page in range(1, MAX_PAGES + 1):
      batch = self._request('GET', path, params={**(params or {}), 'limit': PAGE_SIZE, 'page': page})
      if not batch:
        break
      items.extend(batch)
      if len(batch) < PAGE_SIZE:
        break
    return items
