# renovate-review-bot
A bot that reviews Renovate version bumps and leaves a note about priority and supply chain attack risk

`renovate-triage` runs as a Woodpecker CI step on Forgejo. For each dependency update in a Renovate pull request, it:

1. runs deterministic supply-chain checks against GitHub (tag on a branch, releaser, signatures, provenance, ...),
   looks up fixed and remaining vulnerabilities in OSV, GitHub security advisories and the
   [European Vulnerability Database (EUVD)](https://euvd.enisa.europa.eu/), and looks for heise security alerts that
   mention the package,
2. lets an LLM read the release notes, linked issues and pull requests (from GitHub, GitLab or Codeberg), security
   alerts and the repository with read-only tools to judge how urgent the update is,
3. posts (or updates) a single triage comment and adds the label `blocked` (supply-chain red flags) and one priority
   label: high (confirmed security fix that affects us), medium or low.

## How it works

Release notes and issues are written by the upstream project, i.e. by an attacker if the release is compromised.
Therefore the LLM can neither set nor suppress the supply-chain verdict, and the high priority additionally needs an
advisory from OSV, GitHub or EUVD. The LLM output may only link to GitHub, GitLab and Codeberg, so it cannot leak
repository content through links or images to other hosts.

The EUVD check searches by the product names derived from the package and keeps only products with exactly that name,
apart from an edition suffix: "Nextcloud Server" matches `nextcloud`, "Nextcloud Android app" does not. When several
version ranges without lower bound describe one release branch each (`0 <8.3.8`, `0 <8.7.1`), only the range of the
version's branch applies. For products whose name differs from the package (e.g. `requarks/wiki` is "Wiki.js"), the
LLM can search the EUVD itself; those results do not count as confirmed advisories.

Source repositories on GitHub, GitLab and Codeberg are recognized from the links in the PR body. Without a link,
images from `ghcr.io/<owner>/<name>` are assumed to come from the GitHub repository `<owner>/<name>`. The supply-chain
checks of tags and releases are only available for GitHub.

Labels are only added when the finding is new, so a label removed by a human stays removed. When the urgency changes,
the bot replaces the priority label it added itself.

Compromised releases are usually withdrawn within a day or two. Medium red flags therefore stop blocking once a
release has been public for 48 hours and is unchanged; a release that disappears or whose tag moves after the first
check is a hard red flag. The bot removes `blocked` when the verdict is no longer red, but only if the PR timeline
shows that the bot itself added the label last. The state of the previous run is stored in an HTML comment in the
triage comment.

Modes:

- `pull_request` event: triage the PR of the pipeline; skipped when the versions and findings are unchanged (e.g. a
  rebase).
- `cron` event: re-check all open Renovate PRs for advisories published after the PR was opened and rewrite the full
  report, including the LLM assessment.
- `--pr <number>`: always triage the given PR. `--dry-run` prints the comment instead of posting it.

The command always exits 0 so that it never blocks a merge. Errors are printed to stderr and visible in the CI log.

## Configuration

Secrets:

| Variable | Description |
| --- | --- |
| `RENOVATE_API_TOKEN` | Forgejo token that writes the comment and the labels (required). With the optional `read:user` scope, the bot looks up the token's account; without it, the bot assumes the token belongs to the Renovate account that opens the PRs |
| `GITHUB_TOKEN` | Read-only GitHub token for public repositories (without it GitHub allows 60 requests per hour) |
| `GITLAB_TOKEN` | Optional read-only gitlab.com token (`read_api`); without it, the LLM does not see comments of GitLab issues and merge requests |
| `CODEBERG_TOKEN` | Optional read-only codeberg.org token for higher rate limits |
| `OPENAI_API_KEY` | API key of the OpenAI-compatible API (without it the LLM assessment is skipped) |

Settings:

| Variable | Default | Description |
| --- | --- | --- |
| `OPENAI_API_BASE_URL` | – | OpenAI-compatible API including `/v1`, e.g. `https://api.openai.com/v1` |
| `OPENAI_API_MODEL` | – | Model name |
| `TRIAGE_REPO_PATH` | `CI_WORKSPACE`, else the current directory | Checkout the LLM may search and read |
| `TRIAGE_REPO_DESCRIPTION` | `a repository that deploys and configures our services.` | Completes the prompt sentence "You triage Renovate Bot pull requests for …" |
| `TRIAGE_USAGE_HINTS` | `Which hosts or services use the package.` | Tells the LLM how to find out where a package is used in the repository |
| `TRIAGE_LABEL_BLOCKED` | `blocked` | Label for supply-chain red flags |
| `TRIAGE_LABEL_HIGH` | `Priority/High` | Priority label for confirmed security fixes that affect us |
| `TRIAGE_LABEL_MEDIUM` | `Priority/Medium` | Priority label |
| `TRIAGE_LABEL_LOW` | `Priority/Low` | Priority label |
| `TRIAGE_BRANCH_PREFIX` | `renovate/` | Branch prefix of Renovate PRs |

Woodpecker also provides `CI_FORGE_URL`, `CI_REPO_OWNER`, `CI_REPO_NAME`, `CI_PIPELINE_EVENT`,
`CI_COMMIT_PULL_REQUEST` and `CI_WORKSPACE`.

## Woodpecker setup

Install a release pinned to its commit, so that a moved tag cannot change the code that runs with the repository's
secrets:

```yaml
  renovate-triage:
    image: python:3.15-slim
    environment:
      OPENAI_API_KEY:
        from_secret: OPENAI_API_KEY
      RENOVATE_API_TOKEN:
        from_secret: RENOVATE_API_TOKEN
      GITHUB_TOKEN:
        from_secret: GITHUB_TOKEN
      OPENAI_API_BASE_URL: https://api.openai.com/v1
      OPENAI_API_MODEL: gpt-5
      TRIAGE_REPO_DESCRIPTION: a SaltStack repository that configures our servers.
      TRIAGE_USAGE_HINTS: >-
        Which hosts run the package: states/top.sls maps hostnames to states.
    when:
      - evaluate: 'CI_PIPELINE_EVENT == "pull_request" && CI_COMMIT_SOURCE_BRANCH startsWith "renovate/"'
      - event: cron
        cron: renovate-triage
    commands:
      # renovate: datasource=github-tags depName=netzbegruenung/renovate-review-bot
      - pip install --quiet --root-user-action=ignore https://github.com/netzbegruenung/renovate-review-bot/archive/<commit>.tar.gz # v1.0.0
      - renovate-triage
```

- The secrets must be available for the events `pull_request` and `cron`.
- Add a cron named `renovate-triage` on the default branch, daily before working hours.
- Create the labels in the repository or organisation.

To let Renovate update the pin, add a custom manager to `renovate.json`:

```json
{
  "customType": "regex",
  "description": "renovate-review-bot installed in Woodpecker, pinned to the commit of a release tag",
  "managerFilePatterns": ["/^\\.woodpecker\\.ya?ml$/"],
  "matchStrings": [
    "#\\s*renovate:\\s*datasource=(?<datasource>\\S+) depName=(?<depName>\\S+)\\s+-\\s*pip install .*?/archive/(?<currentDigest>[0-9a-f]{40})\\.tar\\.gz\\s*#\\s*(?<currentValue>\\S+)\\s"
  ]
}
```

The bot then triages its own updates like any other dependency.

## Development

```
renovate_review_bot/
  cli.py           entry point: configuration, clients, pull_request and cron modes
  config.py        settings from environment variables
  triage.py        triage of one PR: checks, LLM assessment, labels, comment
  renovate.py      parsing of the Renovate PR body
  checks.py        all checks of one update
  supply_chain.py  supply-chain checks against the GitHub repository of the release
  advisories.py    security advisories from OSV and GitHub
  euvd.py          vulnerabilities from the European Vulnerability Database
  sources.py       source repositories on GitHub, GitLab and Codeberg, their issues and pull requests
  news.py          heise security alerts
  findings.py      results of the checks and the supply-chain verdict
  prompt.py        LLM prompt
  llm.py           OpenAI-compatible client, read-only tools, parsing of the answer
  labels.py        which labels to add and remove
  comment.py       urgency and the Markdown comment
  state.py         state of the previous run, stored in the comment
  api.py, forgejo.py, github.py, osv.py, repository.py
                   API clients and read-only access to the checkout
```

Run the tests and a local dry run:

```sh
python3 -m venv .venv
.venv/bin/pip install -e '.[test]'
.venv/bin/pytest
CI_FORGE_URL=https://git.example.org CI_REPO_OWNER=org CI_REPO_NAME=salt RENOVATE_API_TOKEN=... \
  TRIAGE_REPO_PATH=../salt .venv/bin/renovate-triage --pr 1234 --dry-run
```

`tests/fake_services.py` fakes Forgejo, GitHub, GitLab, Codeberg, OSV, EUVD, the news feed and the LLM for the
end-to-end tests.

## Releasing

1. Update `version` in `pyproject.toml` and merge it to `main`.
2. Tag the merge commit and push the tag, e.g. `git tag -s v1.1.0 && git push origin v1.1.0`.
3. The `Release` workflow runs the tests, checks that the tag matches the version and creates the GitHub release.
4. Renovate opens PRs in the repositories that use the bot.
