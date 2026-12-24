'''All deterministic checks of one update.'''

import re

from .advisories import check_github_advisories, check_osv
from .findings import INFO, Findings
from .renovate import detect_datasource
from .supply_chain import SourceCheck

MAX_LINKED_ISSUES = 15


def check_update(github, repository, update, pr_body, known=None):
  '''Run the supply-chain and advisory checks. Returns (findings, GitHub repository or None).'''
  datasource = update.datasource or detect_datasource(repository, update.name)
  repo = update.source_repo or (update.name if datasource.startswith('github-') else None)
  findings = Findings.for_update(update, repo, datasource)

  if not update.new:
    findings.add(INFO, 'unparsed', 'Could not parse the versions from the PR body')
    return findings, None
  if update.is_digest:
    findings.add(INFO, 'digest', 'Digest-only update of an unchanged tag, release checks skipped')
    return findings, repo

  old_sha = new_sha = None
  if repo:
    old_sha, new_sha = SourceCheck(github, findings, update, repo, pr_body, known).run()
  else:
    findings.add(INFO, 'no-source', 'Source repository is not on GitHub, supply-chain checks skipped')
  check_osv(findings, update, datasource, old_sha, new_sha)
  if repo and findings.checked:
    check_github_advisories(findings, github, repo, update.old, update.new)
    fetch_linked_issues(findings, github, repo, [pr_body, findings.release_notes])
  return findings, repo


def fetch_linked_issues(findings, github, repo, texts):
  '''Titles and labels of the source repository's issues and PRs linked in the texts.'''
  pattern = re.compile(rf'github\.com/{re.escape(repo)}/(?:issues|pull)/(\d+)', re.IGNORECASE)
  numbers = list(dict.fromkeys(number for text in texts for number in pattern.findall(text or '')))
  for number in numbers[:MAX_LINKED_ISSUES]:
    issue = github.get(f'/repos/{repo}/issues/{number}')
    if issue:
      labels = ', '.join(label['name'] for label in issue.get('labels', []))
      findings.linked_issues.append(f'{repo}#{number}: {issue.get("title", "")} [labels: {labels or "-"}]')
