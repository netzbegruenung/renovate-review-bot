'''Read-only GitHub REST client.'''

import json

import requests

from .util import warn

API_URL = 'https://api.github.com'


class GitHub:
  '''Caches responses. Missing resources and failed requests return None; `errors` counts the failures.'''

  def __init__(self, token):
    self.session = requests.Session()
    self.session.headers.update({
      'Accept': 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
    })
    if token:
      self.session.headers['Authorization'] = f'Bearer {token}'
    self.cache = {}
    self.errors = 0

  def get(self, path, params=None):
    key = (path, json.dumps(params, sort_keys=True))
    if key in self.cache:
      return self.cache[key]
    try:
      response = self.session.get(f'{API_URL}{path}', params=params, timeout=30)
    except requests.RequestException as exc:
      warn(f'GitHub request {path} failed: {exc}')
      self.errors += 1
      return None
    if response.status_code == 404:
      result = None
    elif response.status_code != 200:
      warn(f'GitHub request {path} returned HTTP {response.status_code}: {response.text[:200]}')
      self.errors += 1
      return None
    else:
      result = response.json()
    self.cache[key] = result
    return result

  def failed_since(self, errors_before):
    return self.errors > errors_before
