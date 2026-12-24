'''Command line entry point for Woodpecker CI.

Modes:
  pull_request event   triage the PR of the pipeline; skipped when the
                       versions and findings are unchanged (e.g. a rebase)
  cron event           re-check all open Renovate PRs and rewrite the full
                       report, including the LLM assessment
  --pr                 always triage the given PR

The command always exits 0 so that it never blocks a merge. Errors are
printed to stderr and visible in the CI log. See README.md for the
environment variables.
'''

import argparse
import os
import sys

from . import news
from .checks import Clients
from .config import Config, ConfigError
from .euvd import Euvd
from .forgejo import Forgejo
from .github import GitHub
from .llm import LlmClient
from .renovate import is_renovate_pr
from .repository import Repository
from .sources import IssueSources
from .triage import Triage
from .util import warn


def parse_args(argv):
  parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
  parser.add_argument('--pr', type=int, help='triage this PR number instead of using the CI variables')
  parser.add_argument('--dry-run', action='store_true', help='print the comment instead of posting it')
  return parser.parse_args(argv)


def main(argv=None):
  args = parse_args(argv)
  try:
    config = Config.from_env()
  except ConfigError as exc:
    print(f'Error: {exc}', file=sys.stderr)
    return
  triage = Triage(
    config,
    Forgejo(config.forge_url, config.repo_owner, config.repo_name, config.forge_token),
    _clients(config),
    _repository(config),
    _llm(config),
    args.dry_run,
  )
  if args.pr or config.event == 'pull_request':
    _triage_one(triage, args.pr or config.pull_request, only_if_changed=not args.pr)
  elif config.event == 'cron':
    _triage_all(triage)
  else:
    print(f'Skipping Renovate triage (event={config.event!r}).')


def run():
  sys.stdout.reconfigure(line_buffering=True)
  try:
    main()
  except Exception as exc:  # noqa: BLE001 - never block a merge
    warn(f'Renovate triage failed: {exc!r}')


def _clients(config):
  if not config.github_token:
    warn('GITHUB_TOKEN is not set, GitHub allows only 60 requests per hour.')
  github = GitHub(config.github_token)
  return Clients(github, IssueSources(github, config.gitlab_token, config.codeberg_token), Euvd())


def _repository(config):
  if not os.path.isdir(config.repo_path):
    warn(f'TRIAGE_REPO_PATH {config.repo_path} is not a directory, the LLM cannot read the repository.')
  return Repository(config.repo_path)


def _llm(config):
  if not config.llm.api_key:
    warn('OPENAI_API_KEY is not set, skipping the LLM assessment.')
    return None
  if not (config.llm.base_url and config.llm.model):
    warn('OPENAI_API_BASE_URL or OPENAI_API_MODEL is not set, skipping the LLM assessment.')
    return None
  return LlmClient(config.llm)


def _triage_one(triage, number, only_if_changed):
  pr = triage.forgejo.pull_request(number)
  if not pr:
    return
  if not is_renovate_pr(pr, triage.config.branch_prefix):
    print(f'PR #{number} is not a Renovate PR, skipping.')
    return
  triage.run(pr, news.fetch(), only_if_changed)


def _triage_all(triage):
  prs = [pr for pr in triage.forgejo.open_pull_requests() if is_renovate_pr(pr, triage.config.branch_prefix)]
  print(f'Re-checking {len(prs)} open Renovate PR(s).')
  security_news = news.fetch() if prs else None
  for pr in prs:
    try:
      triage.run(pr, security_news, only_if_changed=False)
    except Exception as exc:  # noqa: BLE001 - continue with the next PR
      warn(f'PR #{pr.get("number")}: triage failed: {exc!r}')
