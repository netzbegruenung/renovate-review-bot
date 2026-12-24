'''The triage comment on the PR: urgency, Markdown report and the state of the previous run.'''

import dataclasses
import json
import re

from . import news
from .findings import LEVELS

COMMENT_MARKER = '<!-- renovate-triage -->'
STATE_RE = re.compile(r'<!-- renovate-triage-state: (\{.*?\}) -->')

VERDICT_TEXT = {
  'red': '❌ red flags, do not merge before a human checked the release',
  'yellow': '⚠️ check before merging',
  'green': '✅ no red flags',
  'unchecked': '⚪ not checked (no GitHub source or digest update)',
}
LEVEL_ICONS = {'hard': '❌', 'medium': '⚠️', 'soft': '⏳', 'info': 'ℹ️'}
URGENCY_ICONS = {'high': '🔴', 'medium': '🟡', 'low': '🟢', None: '⚪'}


@dataclasses.dataclass(frozen=True)
class Urgency:
  level: str | None  # high, medium, low; None if unknown
  text: str

  @property
  def icon(self):
    return URGENCY_ICONS[self.level]


@dataclasses.dataclass(frozen=True)
class LabelChanges:
  added: list = dataclasses.field(default_factory=list)
  failed: list = dataclasses.field(default_factory=list)
  removed: list = dataclasses.field(default_factory=list)


def decide_urgency(assessment, has_advisory):
  '''High urgency needs a fixed advisory from OSV or GitHub, the LLM alone only reads untrusted release notes.'''
  if assessment.level == 'high' and has_advisory:
    return Urgency('high', assessment.reason)
  if assessment.level is None and has_advisory:
    return Urgency('high', 'security advisory fixed (LLM assessment unavailable)')
  if assessment.level == 'high':
    return Urgency('medium', f'{assessment.reason} (no advisory confirms a security fix, check manually)')
  if assessment.level in ('medium', 'low'):
    return Urgency(assessment.level, assessment.reason)
  return Urgency(None, 'LLM assessment unavailable')


def find_triage_comment(comments, login):
  '''(comment id, state) of the triage comment written by the given account, (None, None) if there is none.'''
  for comment in comments:
    if (comment.get('user') or {}).get('login') != login or COMMENT_MARKER not in (comment.get('body') or ''):
      continue
    match = STATE_RE.search(comment['body'])
    try:
      state = json.loads(match.group(1)) if match else None
    except json.JSONDecodeError:
      state = None
    return comment['id'], state
  return None, None


def build_comment(all_findings, verdict, urgency, assessment, model, state, label_changes, note=''):
  state_json = json.dumps(state, sort_keys=True).replace('<', '\\u003c').replace('>', '\\u003e')
  lines = [
    COMMENT_MARKER,
    f'<!-- renovate-triage-state: {state_json} -->',
    '### Renovate Triage',
    '',
    f'**Urgency**: {urgency.icon} {urgency.text}',
    '',
    f'**Supply chain**: {VERDICT_TEXT[verdict]}' + (f' ({note})' if note else ''),
    '',
    *_package_table(all_findings),
    *_signal_lines(all_findings),
    *_advisory_lines(all_findings),
    *_news_lines(all_findings),
  ]
  if assessment:
    lines += ['', f'**Assessment** ({model}, based on untrusted release notes)', '', assessment]
  lines += _label_lines(label_changes)
  lines.append('')
  return '\n'.join(lines)


def _package_table(all_findings):
  lines = ['| Package | Update | Change | Released | Commits | Files |', '| --- | --- | --- | --- | --- | --- |']
  for findings in all_findings:
    facts = findings.facts
    package = facts['package']
    if facts.get('source_repo'):
      package = f'[{package}](https://github.com/{facts["source_repo"]})'
    change = f'`{facts.get("old") or "?"}` → `{facts.get("new") or "?"}`'
    lines.append(f'| {package} | {facts.get("update_type") or "-"} | {change} | {facts.get("released", "-")} '
                 f'| {facts.get("commits", "-")} | {facts.get("files", "-")} |')
  return lines


def _signal_lines(all_findings):
  signals = [signal for findings in all_findings for signal in findings.signals]
  if not signals:
    return []
  lines = ['', '**Supply-chain checks**']
  for signal in sorted(signals, key=lambda signal: LEVELS.index(signal.level)):
    lines.append(f'- {LEVEL_ICONS[signal.level]} {signal.package}: {signal.text}')
  return lines


def _advisory_lines(all_findings):
  advisories = [(findings.package, advisory) for findings in all_findings for advisory in findings.advisories]
  if not advisories:
    return []
  lines = ['', '**Security advisories fixed by this update**']
  for package, advisory in advisories:
    aliases = f' ({", ".join(advisory.aliases)})' if advisory.aliases else ''
    lines.append(f'- {package}: {advisory.id}{aliases}, {advisory.source}: {advisory.summary}')
  return lines


def _news_lines(all_findings):
  items = [item for findings in all_findings for item in findings.news]
  if not items:
    return []
  lines = ['', '**Security news** (heise security alerts that mention the package by name)']
  for item in items:
    title = re.sub(r'([\[\]\\])', r'\\\1', item['title']).replace('<', '&lt;')
    link = news.safe_link(item.get('link'))
    lines.append(f'- {item["package"]}: {f"[{title}]({link})" if link else title} ({item.get("published") or "?"})')
  return lines


def _label_lines(changes):
  def names(labels):
    return ', '.join(f'`{label}`' for label in labels)

  lines = []
  if changes.added:
    lines += ['', f'Labels added: {names(changes.added)}']
  if changes.failed:
    lines += ['', f'Could not add labels, see the CI log: {names(changes.failed)}']
  if changes.removed:
    lines += ['', f'Labels removed: {names(changes.removed)}']
  return lines
