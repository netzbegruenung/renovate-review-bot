'''Cached read-only JSON APIs.'''

import json
import time

import requests

from .util import warn

RETRY_DELAYS = (5, 15, 30)  # seconds before each retry of a rate-limited request
MAX_RETRY_AFTER = 60


class JsonApi:
  '''Missing resources and failed requests return None; `errors` counts the failures.

  quiet_statuses: HTTP statuses that are expected (e.g. 401 for endpoints that need a token) and treated as missing.
  Rate-limited requests (HTTP 429) are retried after the Retry-After header or RETRY_DELAYS.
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
      response = self._get_with_retries(path, params)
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

  def _get_with_retries(self, path, params):
    for delay in (*RETRY_DELAYS, None):
      response = self.session.get(f'{self.base_url}{path}', params=params, timeout=30)
      if response.status_code != 429 or delay is None:
        return response
      delay = _retry_after(response) or delay
      print(f'  {self.name} request {path} was rate-limited, retrying in {delay} s.')
      time.sleep(delay)
    return response


def _retry_after(response):
  try:
    return min(max(int(response.headers.get('Retry-After', '')), 1), MAX_RETRY_AFTER)
  except ValueError:
    return None
