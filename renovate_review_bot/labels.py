'''Which labels to add and remove.

Labels are only added when the finding is new, so a label removed by a human stays removed. The script only removes
labels that it added itself according to the PR timeline.
'''

from .util import warn


def previous_priority(previous_state, labels):
  # "urgent" is the state key of older versions of the script.
  return previous_state.get('priority') or (labels.high if previous_state.get('urgent') else None)


def priority_label(urgency, verdict, labels):
  '''No priority label while the PR is blocked.'''
  if verdict == 'red' or urgency.level is None:
    return None
  return labels.priorities[urgency.level]


def wanted_labels(labels, verdict, priority, previous_state):
  '''Labels for findings that are new since the last run, or that could not be added last time.'''
  previously_failed = previous_state.get('labels_failed') or []
  wanted = []
  if verdict == 'red' and (previous_state.get('supply') != 'red' or labels.blocked in previously_failed):
    wanted.append(labels.blocked)
  if priority and (priority != previous_priority(previous_state, labels) or priority in previously_failed):
    wanted.append(priority)
  return wanted


def stale_labels(labels, verdict, priority, wanted, failed):
  '''Labels that no longer apply: priorities on a blocked PR, "blocked" without red flags, replaced priorities.'''
  if verdict == 'red':
    return list(labels.priorities.values())
  stale = [labels.blocked]
  if priority in wanted and priority not in failed:
    stale += [label for label in labels.priorities.values() if label != priority]
  return stale


class LabelEditor:
  def __init__(self, forgejo, login, dry_run):
    self.forgejo = forgejo
    self.login = login
    self.dry_run = dry_run

  def add(self, number, names):
    '''Add the labels, return the names that are on the PR afterwards.'''
    if not names or self.dry_run:
      return list(names)
    on_pr = self.forgejo.add_labels(number, names)
    added = [name for name in names if name in on_pr]
    print(f'  Labels added: {added or "none"}')
    if len(added) < len(names):
      warn(f'Labels not on PR #{number} after adding: {", ".join(n for n in names if n not in added)}; '
           f'labels on the PR: {", ".join(sorted(on_pr)) or "none"}')
    return added

  def remove_own(self, pr, names):
    '''Remove those of the given labels that this account added last, return the removed names.'''
    number = pr['number']
    removed = []
    for label in pr.get('labels') or []:
      name = label.get('name')
      if name not in names:
        continue
      if not self._added_last_by_us(number, name):
        print(f'  Label {name} was not added by {self.login}, keeping it.')
        continue
      if not self.dry_run and not self.forgejo.remove_label(number, label['id']):
        warn(f'Could not remove label {name} from PR #{number}')
        continue
      print(f'  Label removed: {name}')
      removed.append(name)
    return removed

  def _added_last_by_us(self, number, name):
    events = self.forgejo.label_events(number, name)
    if not events:
      return False
    last = max(events, key=lambda event: event.get('id', 0))
    return last.get('body') == '1' and (last.get('user') or {}).get('login') == self.login
