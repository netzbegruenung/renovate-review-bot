'''Logging, time and text helpers.'''

import datetime
import sys


def warn(message):
  print(f'Warning: {message}', file=sys.stderr)


def log_block(title, text, indent='    '):
  print(title)
  for line in (text or '(empty)').strip().splitlines() or ['(empty)']:
    print(f'{indent}{line}')


def now_utc():
  return datetime.datetime.now(datetime.timezone.utc)


def parse_time(value):
  '''Parse an ISO 8601 timestamp, None if it is missing or invalid.'''
  if not value:
    return None
  try:
    return datetime.datetime.fromisoformat(value.replace('Z', '+00:00'))
  except ValueError:
    return None


def truncate(text, limit):
  text = text or ''
  if len(text) <= limit:
    return text
  return text[:limit] + f'\n[truncated, {len(text) - limit} more characters]'
