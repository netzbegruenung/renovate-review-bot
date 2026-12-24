'''Results of the checks and the supply-chain verdict.'''

import dataclasses

# Signal levels, most severe first
HARD = 'hard'  # red flag
MEDIUM = 'medium'  # suspicious
SOFT = 'soft'  # caution
INFO = 'info'
LEVELS = (HARD, MEDIUM, SOFT, INFO)

# Compromised releases are usually withdrawn within a day or two.
RELEASE_GRACE_HOURS = 48


@dataclasses.dataclass(frozen=True)
class Signal:
  level: str
  key: str  # "<package>:<check>", stored in the comment state to detect new findings
  text: str

  @property
  def package(self):
    return self.key.split(':')[0]


@dataclasses.dataclass(frozen=True)
class Advisory:
  '''A security advisory that affects the old version but not the new one.'''

  id: str
  aliases: tuple
  summary: str
  source: str

  @property
  def ids(self):
    return {self.id, *self.aliases}


@dataclasses.dataclass
class Findings:
  '''Results of all checks of one updated package.'''

  package: str
  facts: dict = dataclasses.field(default_factory=dict)
  signals: list = dataclasses.field(default_factory=list)
  advisories: list = dataclasses.field(default_factory=list)
  checked: bool = False  # the supply-chain checks found the release on GitHub
  release_notes: str = ''
  linked_issues: list = dataclasses.field(default_factory=list)
  news: list = dataclasses.field(default_factory=list)
  age_hours: float | None = None
  # Tag and commit of the release at the first check, kept in the comment state to detect withdrawn releases
  release_record: dict | None = None

  @classmethod
  def for_update(cls, update, source_repo, datasource=None):
    facts = {'package': update.name}
    if datasource is not None:
      facts['datasource'] = datasource
    facts.update({'update_type': update.update_type, 'old': update.old, 'new': update.new, 'source_repo': source_repo})
    return cls(update.name, facts)

  def add(self, level, key, text):
    self.signals.append(Signal(level, f'{self.package}:{key}', text))

  @property
  def aged(self):
    '''Public for RELEASE_GRACE_HOURS without being withdrawn.'''
    return self.age_hours is not None and self.age_hours >= RELEASE_GRACE_HOURS


def supply_verdict(all_findings):
  '''red, yellow, green or unchecked.

  Medium signals of releases that have been public for RELEASE_GRACE_HOURS no longer make the verdict red.
  '''
  levels = [signal.level for findings in all_findings for signal in findings.signals]
  fresh_medium = [
    signal for findings in all_findings if not findings.aged for signal in findings.signals if signal.level == MEDIUM
  ]
  if HARD in levels or len(fresh_medium) >= 2:
    return 'red'
  if MEDIUM in levels or SOFT in levels:
    return 'yellow'
  if not any(findings.checked for findings in all_findings):
    return 'unchecked'
  return 'green'


def verdict_note(all_findings, verdict):
  '''Explains why several medium signals did not make the verdict red.'''
  medium_count = sum(signal.level == MEDIUM for findings in all_findings for signal in findings.signals)
  if verdict != 'red' and medium_count >= 2:
    return (
      f'the medium red flags no longer block, the release has been public for more than '
      f'{RELEASE_GRACE_HOURS} h without being withdrawn'
    )
  return ''
