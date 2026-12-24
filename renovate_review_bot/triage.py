'''Triage of one Renovate pull request: checks, LLM assessment, labels and comment.'''

import json

from . import labels, news, prompt, state
from .checks import check_update
from .comment import LabelChanges, build_comment, decide_urgency, find_triage_comment
from .findings import INFO, Findings, supply_verdict, verdict_note
from .llm import Tools, parse_assessment
from .renovate import parse_updates, product_names
from .util import log_block, warn

LOGGED_FACTS = ('datasource', 'new_tag', 'released', 'branch', 'releaser', 'commits', 'files')


class Triage:
  def __init__(self, config, forgejo, clients, repository, llm, dry_run):
    self.config = config
    self.forgejo = forgejo
    self.clients = clients
    self.repository = repository
    self.llm = llm  # None disables the assessment
    self.dry_run = dry_run

  def run(self, pr, security_news, only_if_changed):
    '''only_if_changed: skip the PR if versions and findings are the same as in the last run (e.g. a rebase).'''
    number = pr['number']
    print(f'Triaging PR #{number}: {pr.get("title", "")}')
    author = (pr.get('user') or {}).get('login')
    if not author:
      warn(f'PR #{number}: author unknown, skipping.')
      return
    updates = parse_updates(pr.get('body') or '')
    if not updates:
      warn(f'PR #{number}: no update table found in the PR body.')
      return
    # Only the account of RENOVATE_API_TOKEN writes the triage comment. Without the read:user scope the account
    # cannot be looked up and is assumed to be the Renovate account that opened the PR.
    login = self.forgejo.login or author
    comment_id, previous_state = find_triage_comment(self.forgejo.comments(number), login)
    previous_state = previous_state or {}

    all_findings, repos = self._check_updates(pr, updates, previous_state, security_news or [])
    verdict = supply_verdict(all_findings)
    new_state = state.build(updates, all_findings, verdict, previous_state)
    changed = state.changed_keys(new_state, previous_state)
    if only_if_changed and not changed:
      print(f'PR #{number}: versions and findings unchanged, skipping.')
      return
    if comment_id:
      print(f'  Existing triage comment {comment_id}, changed: {", ".join(changed) or "nothing (forced)"}')

    advisories = new_state['advisories']
    print(f'Supply-chain verdict: {verdict}; advisories: {", ".join(advisories) or "none"}. Asking the LLM ...')
    assessment = self._assess(pr, all_findings, verdict, repos)
    urgency = decide_urgency(assessment, bool(advisories))
    priority = labels.priority_label(urgency, verdict, self.config.labels)
    print(f'  Urgency: LLM {assessment.level or "none"}, advisories {"yes" if advisories else "no"} '
          f'-> {urgency.icon} {urgency.text}; priority label wanted: {priority or "none"}')

    label_changes = self._update_labels(pr, verdict, priority, previous_state, login)
    if verdict == 'red':
      new_state['priority'] = None
    else:
      new_state['priority'] = priority if urgency.level else labels.previous_priority(previous_state,
                                                                                         self.config.labels)
    if label_changes.failed:
      new_state['labels_failed'] = label_changes.failed

    model = self.llm.model if self.llm else ''
    body = build_comment(all_findings, verdict, urgency, assessment.text, model, new_state, label_changes,
                         verdict_note(all_findings, verdict))
    if self.dry_run:
      print(f'--- comment for PR #{number} (dry run) ---\n{body}\n'
            f'--- labels to add: {label_changes.added or "none"} ---')
    else:
      self._post_comment(number, comment_id, body)

  def _check_updates(self, pr, updates, previous_state, security_news):
    all_findings = []
    repos = []
    for update in updates:
      source = update.source_repo.name if update.source_repo else 'unknown'
      print(f'  {update.name}: {update.old} -> {update.new} ({update.update_type or "?"}, source {source})')
      known = state.known_release(previous_state, update)
      try:
        findings, repo = check_update(self.clients, self.repository, update, pr.get('body') or '', known)
      except Exception as exc:  # noqa: BLE001 - one broken update must not stop the others
        warn(f'Checks for {update.name} failed: {exc!r}')
        repo = update.source_repo
        findings = Findings.for_update(update, repo.url if repo else None)
        findings.add(INFO, 'error', 'Checks failed, see the CI log')
      findings.release_record = findings.release_record or known
      findings.news = news.matching(security_news, product_names(update.name, repo))
      _log_findings(findings)
      all_findings.append(findings)
      repos.append(repo)
    return all_findings, repos

  def _assess(self, pr, all_findings, verdict, repos):
    if not self.llm:
      return parse_assessment(None)
    changed_files = self.forgejo.changed_files(pr['number'])
    messages = [
      prompt.system_message(self.config),
      prompt.user_message(pr, changed_files, all_findings, verdict, self.repository),
    ]
    print(f'  LLM input: {len(messages[1]["content"])} chars')
    text = self.llm.complete(messages, Tools(self.repository, self.clients, repos))
    if text is not None:
      log_block('  LLM answer:', text)
    assessment = parse_assessment(text)
    if text and assessment.level is None:
      warn('The LLM answer has no "URGENCY:" line.')
    return assessment

  def _update_labels(self, pr, verdict, priority, previous_state, login):
    config = self.config.labels
    wanted = labels.wanted_labels(config, verdict, priority, previous_state)
    present = {label['name'] for label in pr.get('labels') or []}
    to_add = [label for label in wanted if label not in present]
    print(f'  Labels: wanted {wanted or "none"}, already present {sorted(present) or "none"}, '
          f'adding {to_add or "none"}')
    editor = labels.LabelEditor(self.forgejo, login, self.dry_run)
    added = editor.add(pr['number'], to_add)
    failed = [label for label in to_add if label not in added]
    removed = editor.remove_own(pr, labels.stale_labels(config, verdict, priority, wanted, failed))
    return LabelChanges(added, failed, removed)

  def _post_comment(self, number, comment_id, body):
    if comment_id:
      posted = self.forgejo.update_comment(comment_id, body)
    else:
      posted = self.forgejo.create_comment(number, body)
    if posted:
      print(f'PR #{number}: triage comment posted.')


def _log_findings(findings):
  facts = {key: value for key, value in findings.facts.items() if key in LOGGED_FACTS}
  print(f'    facts: {json.dumps(facts, ensure_ascii=False)}')
  for signal in findings.signals:
    print(f'    {signal.level}: {signal.text}')
  for advisory in findings.advisories:
    print(f'    fixes advisory {advisory.id} ({advisory.source}): {advisory.summary}')
  for entry in findings.news:
    print(f'    security news {entry["published"]}: {entry["title"]}')
