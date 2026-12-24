'''Version strings as used in tags and advisories.'''

import operator
import re

OPERATORS = {'<': operator.lt, '<=': operator.le, '>': operator.gt, '>=': operator.ge, '=': operator.eq}


def strip_version_prefix(value):
  '''"v1.2.3" -> "1.2.3", "release-2.0" -> "2.0".'''
  match = re.search(r'\d.*', value or '')
  return match.group(0) if match else (value or '')


def version_key(value):
  '''Numeric release part of a version, e.g. "v26.4.1-rc" -> (26, 4, 1). None if there is none.'''
  match = re.match(r'(\d+(?:\.\d+)*)', strip_version_prefix(value or ''))
  if not match:
    return None
  parts = [int(part) for part in match.group(1).split('.')]
  while len(parts) > 1 and parts[-1] == 0:
    parts.pop()
  return tuple(parts)


def in_range(version, version_range):
  '''Evaluate a GitHub advisory range such as ">= 26.0.0, < 26.4.1". None if it cannot be parsed.'''
  key = version_key(version)
  if key is None or not version_range:
    return None
  for constraint in version_range.split(','):
    match = re.fullmatch(r'\s*(<=|>=|<|>|=)?\s*(\S+)\s*', constraint)
    bound = version_key(match.group(2)) if match else None
    if bound is None:
      return None
    if not OPERATORS[match.group(1) or '='](key, bound):
      return False
  return True


def is_patched(version, patched_versions):
  '''Whether a GitHub advisory's patched versions such as ">=9.1.0, >=8.9.2" include the version.

  Each lower bound fixes its own minor release line; the highest one also fixes all later versions.
  '''
  key = version_key(version)
  bounds = [version_key(value.strip().lstrip('>=').strip()) for value in (patched_versions or '').split(',')]
  bounds = [bound for bound in bounds if bound is not None]
  if key is None or not bounds:
    return False
  if key >= max(bounds):
    return True
  line = _padded(key)[:2]
  return any(_padded(bound)[:2] == line and key >= bound for bound in bounds)


def _padded(key):
  return key + (0,) * (3 - len(key))
