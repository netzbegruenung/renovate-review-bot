# renovate-review-bot
A bot that reviews Renovate version bumps and leaves a note about priority and supply chain attack risk

`renovate-triage.py` runs as a Woodpecker CI step on Forgejo. For every Renovate PR it:

- runs deterministic supply-chain checks against GitHub and OSV (tag not on a branch, new releaser, missing signatures
  or provenance, tag moved, malicious-package advisories, ...) and adds the `blocked` label on a red verdict,
- lets an LLM read the release notes, linked issues, heise security alerts and the repository with read-only tools to
  judge the urgency, and adds a high, medium or low priority label,
- posts or updates a single triage comment.

Release notes are written upstream and untrusted, so the LLM cannot change the supply-chain verdict, and the high
priority needs an OSV or GitHub advisory. A daily cron re-checks open Renovate PRs. See the docstring of the script for
details.

## Configuration

Secrets:

| Variable | Description |
| --- | --- |
| `RENOVATE_API_TOKEN` | Forgejo token that writes the comment and the labels (required) |
| `GITHUB_TOKEN` | Read-only GitHub token for public repositories (without it GitHub allows 60 requests per hour) |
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

Woodpecker also provides `CI_FORGE_URL`, `CI_REPO_OWNER`, `CI_REPO_NAME`, `CI_PIPELINE_EVENT` and
`CI_COMMIT_PULL_REQUEST`.

## Woodpecker setup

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
      - pip install --quiet --root-user-action=ignore requests
      - python -c 'import sys, urllib.request; urllib.request.urlretrieve(sys.argv[1], "/tmp/renovate-triage.py")' https://raw.githubusercontent.com/netzbegruenung/renovate-review-bot/main/renovate-triage.py
      - python /tmp/renovate-triage.py
```

Pin a commit instead of `main` in the download URL so that changes to the bot are reviewed before they run with the
repository's secrets.

- The secrets must be available for the events `pull_request` and `cron`.
- Add a cron named `renovate-triage` on the default branch, daily before working hours.
- Create the labels in the repository or organisation.

Local test without posting:

```sh
CI_FORGE_URL=https://git.example.org CI_REPO_OWNER=org CI_REPO_NAME=salt RENOVATE_API_TOKEN=... \
  TRIAGE_REPO_PATH=../salt python3 renovate-triage.py --pr 1234 --dry-run
```
