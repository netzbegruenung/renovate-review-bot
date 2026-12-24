import pytest

from renovate_review_bot import labels, news
from renovate_review_bot.comment import Urgency, decide_urgency
from renovate_review_bot.config import Labels
from renovate_review_bot.findings import HARD, MEDIUM, Findings, supply_verdict
from renovate_review_bot.llm import Assessment, parse_assessment, sanitize_markdown
from renovate_review_bot.renovate import Update, compare_tags, parse_updates
from renovate_review_bot.repository import Repository
from renovate_review_bot.versions import in_range, version_key

RENOVATE_BODY = '''This PR contains the following updates:

| Package | Datasource | Update | Change |
|---|---|---|---|
| [keycloak/keycloak](https://www.keycloak.org) ([source](https://github.com/keycloak/keycloak)) | github-releases | **patch** | `26.4.0` -> `26.4.1` |
| redis | docker | major | `7` → `8` |

Text

| Not | A | Renovate | Table |
|---|---|---|---|
| a | b | c | d |
'''


def test_parse_updates():
  assert parse_updates(RENOVATE_BODY) == [
    Update('keycloak/keycloak', 'keycloak/keycloak', 'patch', 'github-releases', '26.4.0', '26.4.1'),
    Update('redis', None, 'major', 'docker', '7', '8'),
  ]


def test_compare_tags_only_of_the_given_repository():
  text = 'https://github.com/a/b/compare/v1.0...v1.1 https://github.com/c/d/compare/x...y'
  assert compare_tags(text, 'A/B') == [('v1.0', 'v1.1')]


@pytest.mark.parametrize(('version', 'expected'), [('v26.4.1-rc', (26, 4, 1)), ('2.0.0', (2,)), ('latest', None)])
def test_version_key(version, expected):
  assert version_key(version) == expected


@pytest.mark.parametrize(('version', 'version_range', 'expected'), [
  ('26.3.0', '>= 26.0.0, < 26.4.1', True),
  ('26.4.1', '>= 26.0.0, < 26.4.1', False),
  ('1.0', '= 1.0.0', True),
  ('1.0', '< unknown', None),
])
def test_in_range(version, version_range, expected):
  assert in_range(version, version_range) is expected


def findings_with(*levels, age_hours=None):
  findings = Findings('pkg', checked=True, age_hours=age_hours)
  for number, level in enumerate(levels):
    findings.add(level, f'check-{number}', 'text')
  return findings


@pytest.mark.parametrize(('levels', 'age_hours', 'verdict'), [
  ((), None, 'green'),
  ((MEDIUM,), None, 'yellow'),
  ((MEDIUM, MEDIUM), 1, 'red'),
  ((MEDIUM, MEDIUM), 72, 'yellow'),
  ((HARD,), 72, 'red'),
])
def test_supply_verdict(levels, age_hours, verdict):
  assert supply_verdict([findings_with(*levels, age_hours=age_hours)]) == verdict


def test_supply_verdict_unchecked():
  assert supply_verdict([Findings('pkg')]) == 'unchecked'


@pytest.mark.parametrize(('assessment', 'has_advisory', 'level'), [
  (Assessment('high', 'rce'), True, 'high'),
  (Assessment('high', 'rce'), False, 'medium'),
  (Assessment(), True, 'high'),
  (Assessment(), False, None),
  (Assessment('low', 'routine'), True, 'low'),
])
def test_decide_urgency(assessment, has_advisory, level):
  assert decide_urgency(assessment, has_advisory).level == level


def test_parse_assessment():
  assert parse_assessment('URGENCY: Medium - bug fixes\n\n**Usage**\n- host') == Assessment(
    'medium', 'bug fixes', '**Usage**\n- host')
  assert parse_assessment('no urgency line') == Assessment(None, '', 'no urgency line')
  assert parse_assessment('  ') == Assessment()


def test_sanitize_markdown_removes_external_links_and_images():
  text = '![x](https://evil.example/a?d=secret) [ok](https://github.com/a/b) //evil.example <img>'
  assert sanitize_markdown(text) == '!\\[x]([link removed]) [ok](https://github.com/a/b) [link removed] &lt;img>'


def test_news_matching():
  terms = news.search_terms('RocketChat/Rocket.Chat', 'RocketChat/Rocket.Chat')
  assert terms == ['Rocket.Chat', 'RocketChat']
  entries = [{'title': 'Lücke in Rocket.Chat', 'summary': ''}, {'title': 'MyRocket.Chat', 'summary': ''}]
  assert news.matching(entries, terms) == entries[:1]


LABELS = Labels(high='Prio/High', medium='Prio/Medium', low='Prio/Low')


def test_labels_are_only_added_for_new_findings():
  assert labels.wanted_labels(LABELS, 'red', None, {}) == ['blocked']
  assert labels.wanted_labels(LABELS, 'red', None, {'supply': 'red'}) == []
  assert labels.wanted_labels(LABELS, 'red', None, {'supply': 'red', 'labels_failed': ['blocked']}) == ['blocked']
  assert labels.wanted_labels(LABELS, 'green', 'Prio/Low', {'priority': 'Prio/Low'}) == []
  assert labels.wanted_labels(LABELS, 'green', 'Prio/High', {'urgent': True}) == []


def test_priority_label():
  assert labels.priority_label(Urgency('medium', ''), 'green', LABELS) == 'Prio/Medium'
  assert labels.priority_label(Urgency('high', ''), 'red', LABELS) is None
  assert labels.priority_label(Urgency(None, ''), 'green', LABELS) is None


def test_stale_labels():
  assert labels.stale_labels(LABELS, 'red', None, ['blocked'], []) == ['Prio/High', 'Prio/Medium', 'Prio/Low']
  assert labels.stale_labels(LABELS, 'green', 'Prio/Low', ['Prio/Low'], []) == ['blocked', 'Prio/High', 'Prio/Medium']
  assert labels.stale_labels(LABELS, 'green', 'Prio/Low', ['Prio/Low'], ['Prio/Low']) == ['blocked']


def test_repository_read_stays_inside(tmp_path):
  (tmp_path / 'repo').mkdir()
  (tmp_path / 'repo' / 'a.sls').write_text('one\ntwo\n')
  (tmp_path / 'secret').write_text('secret')
  repository = Repository(tmp_path / 'repo')
  assert repository.read('a.sls', 2) == '2: two'
  assert repository.read('../secret') == 'error: path outside of the repository'
  assert repository.grep('TWO') == [('a.sls', 2, 'two')]
