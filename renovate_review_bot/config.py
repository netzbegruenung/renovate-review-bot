'''Settings from environment variables, see README.md.'''

import dataclasses
import os


class ConfigError(Exception):
  pass


def env(name, default=''):
  return os.environ.get(name, '').strip() or default


def require_env(name):
  value = env(name)
  if not value:
    raise ConfigError(f'required environment variable {name!r} is not set')
  return value


@dataclasses.dataclass(frozen=True)
class Labels:
  blocked: str = 'blocked'
  high: str = 'Priority/High'
  medium: str = 'Priority/Medium'
  low: str = 'Priority/Low'

  @property
  def priorities(self):
    '''Priority label per urgency level.'''
    return {'high': self.high, 'medium': self.medium, 'low': self.low}


@dataclasses.dataclass(frozen=True)
class LlmSettings:
  base_url: str = ''
  model: str = ''
  api_key: str = ''


@dataclasses.dataclass(frozen=True)
class Config:
  forge_url: str
  repo_owner: str
  repo_name: str
  forge_token: str
  github_token: str = ''
  gitlab_token: str = ''
  codeberg_token: str = ''
  llm: LlmSettings = LlmSettings()
  repo_path: str = '.'
  repo_description: str = 'a repository that deploys and configures our services.'
  usage_hints: str = 'Which hosts or services use the package.'
  labels: Labels = Labels()
  branch_prefix: str = 'renovate/'
  event: str = ''
  pull_request: str = ''

  @classmethod
  def from_env(cls):
    defaults = cls('', '', '', '')
    return cls(
      forge_url=require_env('CI_FORGE_URL').rstrip('/'),
      repo_owner=require_env('CI_REPO_OWNER'),
      repo_name=require_env('CI_REPO_NAME'),
      forge_token=require_env('RENOVATE_API_TOKEN'),
      github_token=env('GITHUB_TOKEN'),
      gitlab_token=env('GITLAB_TOKEN'),
      codeberg_token=env('CODEBERG_TOKEN'),
      llm=LlmSettings(
        base_url=env('OPENAI_API_BASE_URL').rstrip('/'),
        model=env('OPENAI_API_MODEL'),
        api_key=env('OPENAI_API_KEY'),
      ),
      repo_path=env('TRIAGE_REPO_PATH', env('CI_WORKSPACE', os.getcwd())),
      repo_description=env('TRIAGE_REPO_DESCRIPTION', defaults.repo_description),
      usage_hints=env('TRIAGE_USAGE_HINTS', defaults.usage_hints),
      labels=Labels(
        blocked=env('TRIAGE_LABEL_BLOCKED', defaults.labels.blocked),
        high=env('TRIAGE_LABEL_HIGH', defaults.labels.high),
        medium=env('TRIAGE_LABEL_MEDIUM', defaults.labels.medium),
        low=env('TRIAGE_LABEL_LOW', defaults.labels.low),
      ),
      branch_prefix=env('TRIAGE_BRANCH_PREFIX', defaults.branch_prefix),
      event=env('CI_PIPELINE_EVENT'),
      pull_request=env('CI_COMMIT_PULL_REQUEST'),
    )
