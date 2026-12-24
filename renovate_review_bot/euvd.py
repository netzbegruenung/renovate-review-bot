'''Vulnerabilities from the European Vulnerability Database (EUVD) of ENISA.

The product search matches every word of the query, so the results are filtered to products whose name is the
package name, apart from an edition suffix: "Nextcloud Server" matches "nextcloud", "Nextcloud Android app" does not.
'''

import dataclasses
import re

from .api import JsonApi
from .findings import INFO, Advisory
from .versions import in_range, version_key

API_URL = 'https://euvdservices.enisa.europa.eu/api'
PAGE_SIZE = 100
MAX_PAGES = 3
EDITION_SUFFIXES = {'server', 'oss', 'community', 'ce', 'core'}
SINGLE_VERSION_RE = re.compile(r'v?\d[\w.+-]*', re.IGNORECASE)
VERSION_RANGE_RE = re.compile(r'(?:(?P<low>[^\s,<≤]+),?\s*)?(?P<operator><=|<|≤)\s*(?P<high>\S+)')
MAX_SEARCH_RESULTS = 30


class Euvd(JsonApi):
  def __init__(self):
    super().__init__('EUVD', API_URL)

  def search(self, product, vendor=''):
    '''Vulnerabilities of products whose name contains all words of `product` (the last one as a prefix).'''
    items = []
    for page in range(MAX_PAGES):
      params = {'product': product, 'size': PAGE_SIZE, 'page': page}
      if vendor:
        params['vendor'] = vendor
      result = self.get('/search', params)
      batch = (result or {}).get('items') or []
      items.extend(batch)
      if len(batch) < PAGE_SIZE or len(items) >= result.get('total', 0):
        break
    return items


@dataclasses.dataclass(frozen=True)
class VersionRange:
  text: str  # advisory range for versions.in_range
  upper: str | None = None  # upper bound of ranges without lower bound ("0 <8.3.8")

  @classmethod
  def parse(cls, product_version):
    '''None for versions that cannot be compared, e.g. vendor builds like "patch: 26.4-29".'''
    text = (product_version or '').strip()
    if SINGLE_VERSION_RE.fullmatch(text):
      return cls(f'= {text}')
    match = VERSION_RANGE_RE.fullmatch(text)
    if not match:
      return None
    operator = '<' if match['operator'] == '<' else '<='
    lower = [f'>= {match["low"]}'] if match['low'] else []
    is_open = not match['low'] or version_key(match['low']) == (0,)
    return cls(', '.join([*lower, f'{operator} {match["high"]}']), match['high'] if is_open else None)


def version_range(product_version):
  '''EUVD product version as advisory range, e.g. "3.12.0 <3.12.4" -> ">= 3.12.0, < 3.12.4".'''
  parsed = VersionRange.parse(product_version)
  return parsed.text if parsed else None


def affects(version, ranges):
  '''True, False, or None if no range can be evaluated.

  Several ranges without lower bound usually describe one release branch each, e.g. "0 <8.3.8" and "0 <8.7.1" for
  fixes in 8.3.8 and 8.7.1. Then only the range of the version's branch applies, if there is one.
  '''
  open_ranges = [value for value in ranges if value.upper]
  branch = (version_key(version) or ())[:2]
  same_branch = [value for value in open_ranges if (version_key(value.upper) or ())[:2] == branch]
  if len(open_ranges) >= 2 and branch and same_branch:
    ranges = [value for value in ranges if not value.upper] + same_branch
  results = [in_range(version, value.text) for value in ranges]
  if any(results):
    return True
  return False if results and all(result is False for result in results) else None


def same_product(product_name, names):
  words = (product_name or '').split()
  if len(words) > 1 and words[-1].lower() in EDITION_SUFFIXES:
    words = words[:-1]
  return _normalize(' '.join(words)) in {_normalize(name) for name in names}


def check(findings, euvd, update, product_names):
  '''Record vulnerabilities that affect the old version but not the new one, and list those that remain.'''
  if not update.new or not product_names:
    return
  errors_before = euvd.errors
  known = {advisory_id for advisory in findings.advisories for advisory_id in advisory.ids}
  remaining = []
  for item in _vulnerabilities(euvd, product_names):
    ranges = [
      VersionRange.parse(entry.get('product_version'))
      for entry in item.get('enisaIdProduct') or []
      if same_product(((entry.get('product') or {}).get('name')), product_names)
    ]
    ranges = [value for value in ranges if value]
    if not ranges:
      continue
    new_affected = affects(update.new, ranges)
    if new_affected:
      remaining.append(item['id'])
      continue
    advisory = _advisory(item)
    if update.old and affects(update.old, ranges) and new_affected is False and not advisory.ids & known:
      findings.advisories.append(advisory)
      known |= advisory.ids
  if remaining:
    findings.add(INFO, 'euvd-remaining-vulns',
                 f'EUVD lists vulnerabilities that still affect the new version: {", ".join(remaining[:8])}')
  if euvd.failed_since(errors_before):
    findings.add(INFO, 'euvd-unavailable', 'EUVD requests failed, its vulnerabilities are incomplete (see the CI log)')


def format_search(items):
  '''Search results for the LLM.'''
  if not items:
    return 'no vulnerabilities found'
  lines = []
  for item in items[:MAX_SEARCH_RESULTS]:
    products = '; '.join(sorted({
      f'{(entry.get("product") or {}).get("name", "?")} {entry.get("product_version", "")}'.strip()
      for entry in item.get('enisaIdProduct') or []
    }))
    exploited = f', exploited since {item["exploitedSince"]}' if item.get('exploitedSince') else ''
    description = ' '.join((item.get('description') or '').split())[:300]
    lines.append(f'{item.get("id")} ({", ".join(_aliases(item)) or "-"}), CVSS {item.get("baseScore", "?")}'
                 f'{exploited}, published {item.get("datePublished", "?")}\n  affected: {products}\n  {description}')
  if len(items) > MAX_SEARCH_RESULTS:
    lines.append(f'[{len(items) - MAX_SEARCH_RESULTS} more results, use a more specific product name]')
  return '\n'.join(lines)


def _vulnerabilities(euvd, product_names):
  items = {}
  for name in dict.fromkeys(_normalize(name) for name in product_names):
    query = next(original for original in product_names if _normalize(original) == name)
    for item in euvd.search(query):
      items.setdefault(item.get('id'), item)
  return [item for key, item in items.items() if key]


def _aliases(item):
  return tuple(alias for alias in (item.get('aliases') or '').split() if alias.startswith(('CVE-', 'GHSA-')))


def _advisory(item):
  description = ((item.get('description') or '').strip().splitlines() or [''])[0]
  exploited = 'EXPLOITED ' if item.get('exploitedSince') else ''
  score = f'CVSS {item["baseScore"]} ' if item.get('baseScore') is not None else ''
  return Advisory(item['id'], _aliases(item), f'{exploited}{score}{description}'.strip()[:160], 'EUVD')


def _normalize(name):
  return re.sub(r'[\W_]', '', name or '').lower()
