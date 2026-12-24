'''All deterministic checks of one update.'''

import dataclasses

from . import euvd
from .advisories import check_github_advisories, check_osv
from .findings import INFO, Findings
from .renovate import detect_datasource, product_names
from .sources import GITHUB, SourceRepo, linked_issues
from .supply_chain import SourceCheck

MAX_LINKED_ISSUES = 15


@dataclasses.dataclass(frozen=True)
class Clients:
  github: object  # GitHub
  issues: object  # IssueSources
  euvd: object  # Euvd


def source_repo(update, datasource):
  if update.source_repo:
    return update.source_repo
  return SourceRepo(GITHUB, update.name) if datasource.startswith('github-') else None


def check_update(clients, repository, update, pr_body, known=None):
  '''Run the supply-chain and vulnerability checks. Returns (findings, source repository or None).'''
  datasource = update.datasource or detect_datasource(repository, update.name)
  repo = source_repo(update, datasource)
  findings = Findings.for_update(update, repo.url if repo else None, datasource)

  if not update.new:
    findings.add(INFO, 'unparsed', 'Could not parse the versions from the PR body')
    return findings, None
  if update.is_digest:
    findings.add(INFO, 'digest', 'Digest-only update of an unchanged tag, release checks skipped')
    return findings, repo

  old_sha = new_sha = None
  if repo and repo.is_github:
    old_sha, new_sha = SourceCheck(clients.github, findings, update, repo.path, pr_body, known).run()
  elif repo:
    findings.add(INFO, 'no-source', f'Supply-chain checks are only available for GitHub, skipped for {repo.url}')
  else:
    findings.add(INFO, 'no-source', 'Source repository is not on GitHub, supply-chain checks skipped')
  check_osv(findings, update, datasource, old_sha, new_sha)
  if repo and findings.checked:
    check_github_advisories(findings, clients.github, repo.path, update.old, update.new)
  euvd.check(findings, clients.euvd, update, product_names(update.name, repo))
  if repo:
    fetch_linked_issues(findings, clients.issues, repo, [pr_body, findings.release_notes])
  return findings, repo


def fetch_linked_issues(findings, issues, repo, texts):
  '''Titles and labels of the source repository's issues and pull requests linked in the texts.'''
  for ref in linked_issues(repo, texts)[:MAX_LINKED_ISSUES]:
    issue = issues.fetch(ref)
    if issue:
      findings.linked_issues.append(f'{ref.label}: {issue.title} [labels: {", ".join(issue.labels) or "-"}]')
