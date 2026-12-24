'''heise security alerts that mention an updated package.'''

import html
import re
import urllib.parse
from xml.etree import ElementTree

import requests

from .util import warn

FEED_URL = 'https://www.heise.de/security/Alerts/feed.xml'
FEED_HOST = 'www.heise.de'
ATOM_NS = '{http://www.w3.org/2005/Atom}'
MAX_NEWS_PER_PR = 10
GENERIC_TERMS = {
  'action', 'actions', 'api', 'app', 'base', 'client', 'core', 'docker', 'hooks', 'image', 'library',
  'release', 'server', 'tools', 'web',
}


def fetch():
  '''Entries of the feed (the latest few days only), or None if it cannot be read.'''
  try:
    response = requests.get(FEED_URL, timeout=30)
    response.raise_for_status()
    root = ElementTree.fromstring(response.content)
  except (requests.RequestException, ElementTree.ParseError) as exc:
    warn(f'Security news feed {FEED_URL} unavailable: {exc}')
    return None
  entries = [_parse_entry(entry) for entry in root.iter(f'{ATOM_NS}entry')]
  print(f'Security news feed: {len(entries)} entries.')
  return [entry for entry in entries if entry['id'] and entry['title']]


def safe_link(url):
  '''The URL if it is an https link to the feed's site, else an empty string.'''
  parts = urllib.parse.urlsplit(url or '')
  return url if parts.scheme == 'https' and parts.hostname == FEED_HOST else ''


def search_terms(name, repo):
  '''Product names to look for, e.g. "RocketChat/Rocket.Chat" -> Rocket.Chat, RocketChat.'''
  candidates = [name.split('/')[-1]]
  if repo and '/' in repo:
    owner, repo_name = repo.split('/', 1)
    candidates.append(repo_name)
    if re.sub(r'\W', '', owner).lower() == re.sub(r'\W', '', repo_name).lower():
      candidates.append(owner)
  terms = []
  for candidate in candidates:
    shortened = re.sub(r'[-_](server|docker|ce|oss|community|app|core)$', '', candidate, flags=re.IGNORECASE)
    for term in (candidate, shortened):
      if len(term) >= 3 and term.lower() not in GENERIC_TERMS and term.lower() not in map(str.lower, terms):
        terms.append(term)
  return terms


def matching(news, terms):
  '''Entries whose title or summary contains one of the terms as a word.'''
  if not terms:
    return []
  pattern = re.compile(r'(?<![\w.])(?:' + '|'.join(map(re.escape, terms)) + r')(?!\w)', re.IGNORECASE)
  return [entry for entry in news if pattern.search(f'{entry["title"]} {entry["summary"]}')]


def merge(all_findings, previous):
  '''Current feed matches plus the ones from earlier runs, which drop out of the short feed after a few days.

  Updates findings.news and returns the merged entries without summaries for the comment state.
  '''
  packages = {findings.package for findings in all_findings}
  items = {}
  for item in previous if isinstance(previous, list) else []:
    if isinstance(item, dict) and item.get('package') in packages and item.get('id') and item.get('title'):
      items[(item['package'], item['id'])] = item
  for findings in all_findings:
    for entry in findings.news:
      items[(findings.package, entry['id'])] = {
        'package': findings.package, **{key: entry[key] for key in ('id', 'title', 'link', 'published')},
      }
  merged = sorted(items.values(), key=lambda item: (item.get('published') or '', item['id']), reverse=True)
  merged = merged[:MAX_NEWS_PER_PR]
  for findings in all_findings:
    summaries = {entry['id']: entry.get('summary', '') for entry in findings.news}
    findings.news = [
      {**item, 'summary': summaries.get(item['id'], '')} for item in merged if item['package'] == findings.package
    ]
  return merged


def _plain_text(value):
  return ' '.join(html.unescape(re.sub(r'<[^>]+>', ' ', value or '')).split())


def _parse_entry(entry):
  link = entry.find(f'{ATOM_NS}link')
  return {
    'id': entry.findtext(f'{ATOM_NS}id', ''),
    'title': _plain_text(entry.findtext(f'{ATOM_NS}title', ''))[:200],
    'summary': _plain_text(entry.findtext(f'{ATOM_NS}summary', ''))[:500],
    'link': safe_link(link.get('href') if link is not None else ''),
    'published': (entry.findtext(f'{ATOM_NS}published') or entry.findtext(f'{ATOM_NS}updated') or '')[:10],
  }
