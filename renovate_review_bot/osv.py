'''Vulnerability lookups in the OSV database.'''

import requests

from .util import warn

API_URL = 'https://api.osv.dev/v1/query'

# Renovate datasource -> OSV ecosystem
ECOSYSTEMS = {
  'pypi': 'PyPI',
  'packagist': 'Packagist',
  'npm': 'npm',
  'go': 'Go',
  'rubygems': 'RubyGems',
  'crate': 'crates.io',
  'maven': 'Maven',
  'nuget': 'NuGet',
}


def query_package(name, ecosystem, version):
  return _query({'package': {'name': name, 'ecosystem': ecosystem}, 'version': version})


def query_commit(sha):
  return _query({'commit': sha})


def _query(payload):
  '''Vulnerabilities as returned by OSV, None if the request failed.'''
  try:
    response = requests.post(API_URL, json=payload, timeout=30)
  except requests.RequestException as exc:
    warn(f'OSV request failed: {exc}')
    return None
  if response.status_code != 200:
    warn(f'OSV returned HTTP {response.status_code}: {response.text[:200]}')
    return None
  return response.json().get('vulns', [])
