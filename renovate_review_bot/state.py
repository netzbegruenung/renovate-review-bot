'''State of the previous run, stored as JSON in an HTML comment of the triage comment.'''

from . import news
from .findings import HARD, MEDIUM, SOFT


def known_release(previous_state, update):
  '''Tag and commit of the new version recorded at an earlier check, None if there is none.'''
  releases = previous_state.get('releases')
  known = releases.get(update.name) if isinstance(releases, dict) else None
  if isinstance(known, dict) and known.get('version') == update.new and known.get('tag') and known.get('sha'):
    return known
  return None


def build(updates, all_findings, verdict, previous_state):
  '''New state; also merges the security news of earlier runs into the findings.'''
  return {
    'supply': verdict,
    'signals': sorted(signal.key for findings in all_findings for signal in findings.signals
                      if signal.level in (HARD, MEDIUM, SOFT)),
    'advisories': advisory_ids(all_findings),
    'versions': sorted(f'{update.name}:{update.old}->{update.new}' for update in updates),
    'releases': {findings.package: findings.release_record for findings in all_findings if findings.release_record},
    'news': news.merge(all_findings, previous_state.get('news')),
  }


def advisory_ids(all_findings):
  return sorted({advisory.id for findings in all_findings for advisory in findings.advisories})


def changed_keys(state, previous_state):
  '''Keys that differ from the previous run; failed labels are retried.'''
  changed = [key for key in state if previous_state.get(key) != state[key]]
  if previous_state.get('labels_failed'):
    changed.append('labels_failed')
  return changed
