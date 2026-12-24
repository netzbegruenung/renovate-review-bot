'''Cached read-only JSON APIs.'''

import json

import requests

from .util import warn


class JsonApi:
  '''Missing resources and failed requests return None; `errors` counts the failures.

  quiet_statuses: HTTP statuses that are expected (e.g. 401 for endpoints that need a token) and treated as missing.
  '''

  def __init__(self, name, base_url, headers=None, quiet_statuses=()):
    self.name = name
    self.base_url = base_url.rstrip('/')
    self.session = requests.Session()
    self.session.headers.update(headers or {})
    self.quiet_statuses = quiet_statuses
    self.cache = {}
    self.errors = 0

  def get(self, path, params=None):
    key = (path, json.dumps(params, sort_keys=True))
    if key in self.cache:
      return self.cache[key]
    try:
      response = self.session.get(f'{self.base_url}{path}', params=params, timeout=30)
    except requests.RequestException as exc:
      warn(f'{self.name} request {path} failed: {exc}')
      self.errors += 1
      return None
    if response.status_code == 404 or response.status_code in self.quiet_statuses:
      result = None
    elif response.status_code != 200:
      warn(f'{self.name} request {path} returned HTTP {response.status_code}: {response.text[:200]}')
      self.errors += 1
      return None
    else:
      result = response.json()
    self.cache[key] = result
    return result

  def failed_since(self, errors_before):
    return self.errors > errors_before
