import pytest

from renovate_review_bot import euvd, labels, news, prompt
from renovate_review_bot.checks import source_repo
from renovate_review_bot.comment import Urgency, decide_urgency
from renovate_review_bot.config import Labels
from renovate_review_bot.findings import HARD, MEDIUM, Findings, supply_verdict
from renovate_review_bot.llm import Assessment, parse_assessment, sanitize_markdown
from renovate_review_bot.renovate import Update, compare_tags, parse_updates, product_names
from renovate_review_bot.repository import Repository
from renovate_review_bot.sources import CODEBERG, GITHUB, GITLAB, SourceRepo, linked_issues
from renovate_review_bot.versions import in_range, is_patched, version_key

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
    Update('keycloak/keycloak', SourceRepo(GITHUB, 'keycloak/keycloak'), 'patch', 'github-releases', '26.4.0',
           '26.4.1'),
    Update('redis', None, 'major', 'docker', '7', '8'),
  ]


@pytest.mark.parametrize(('url', 'expected'), [
  ('https://redirect.github.com/acme/widget.git', SourceRepo(GITHUB, 'acme/widget')),
  ('https://github.com/acme/widget/releases/tag/v1', SourceRepo(GITHUB, 'acme/widget')),
  ('https://gitlab.com/group/sub/tool/-/releases', SourceRepo(GITLAB, 'group/sub/tool')),
  ('https://gitlab.com/group/tool/tags/v1', SourceRepo(GITLAB, 'group/tool')),
  ('https://codeberg.org/forgejo/forgejo/src/branch/main', SourceRepo(CODEBERG, 'forgejo/forgejo')),
  ('https://gitlab.com/group', None),
  ('https://example.org/a/b', None),
])
def test_source_repo_from_url(url, expected):
  assert SourceRepo.from_url(url) == expected


@pytest.mark.parametrize(('name', 'datasource', 'expected'), [
  ('ghcr.io/formbricks/formbricks', 'docker', SourceRepo(GITHUB, 'formbricks/formbricks')),
  ('ghcr.io/acme/widget/worker', 'docker', SourceRepo(GITHUB, 'acme/widget')),
  ('acme/widget', 'github-tags', SourceRepo(GITHUB, 'acme/widget')),
  ('ghcr.io/acme', 'docker', None),
  ('redis', 'docker', None),
])
def test_source_repo_guess(name, datasource, expected):
  assert source_repo(Update(name), datasource) == expected


def test_prompt_reports_missing_release_notes(tmp_path):
  findings = [Findings('ghcr.io/acme/widget'), Findings('redis', release_notes='Fixes')]

  def message(body):
    return prompt.user_message({'body': body}, [], findings, 'unchecked', Repository(tmp_path))['content']

  assert 'No release notes found for ghcr.io/acme/widget (' in message('Update')
  with_notes = '### Release Notes\n<details><summary>acme/widget (ghcr.io/acme/widget)</summary>'
  assert 'No release notes found' not in message(with_notes)


def test_linked_issues():
  repo = SourceRepo(GITLAB, 'group/tool')
  text = ('https://gitlab.com/group/tool/-/merge_requests/3 https://gitlab.com/group/tool/-/issues/3 '
          'https://gitlab.com/group/tool/issues/4 https://gitlab.com/group/tool/-/issues/3 '
          'https://gitlab.com/group/other/-/issues/5')
  assert [ref.label for ref in linked_issues(repo, [text])] == [
    'gitlab.com/group/tool!3', 'gitlab.com/group/tool#3', 'gitlab.com/group/tool#4']
  codeberg = SourceRepo(CODEBERG, 'owner/project')
  assert [ref.pull_request for ref in linked_issues(codeberg, ['codeberg.org/owner/project/pulls/7'])] == [True]


@pytest.mark.parametrize(('product_version', 'expected'), [
  ('3.12.0 <3.12.4', '>= 3.12.0, < 3.12.4'),
  ('0 ≤9.0.1', '>= 0, <= 9.0.1'),
  ('< 0.126.4', '< 0.126.4'),
  ('1.7.9, < 3.3.2', '>= 1.7.9, < 3.3.2'),
  ('8.3.2', '= 8.3.2'),
  ('patch: 26.4-29', None),
  ('unspecified', None),
])
def test_euvd_version_range(product_version, expected):
  assert euvd.version_range(product_version) == expected


ROCKET_CHAT_BACKPORTS = ['0 <8.3.8', '0 <8.7.1', '0 <8.5.3', '0 <7.10.15', '0 <8.8.0', '0 <8.4.6']


@pytest.mark.parametrize(('version', 'product_versions', 'expected'), [
  ('8.3.7', ROCKET_CHAT_BACKPORTS, True),
  ('8.3.8', ROCKET_CHAT_BACKPORTS, False),
  ('8.6.1', ROCKET_CHAT_BACKPORTS, True),
  ('8.8.0', ROCKET_CHAT_BACKPORTS, False),
  ('8.3.8', ['0 <9.0.0'], True),
  ('11.6.17', ['9.0.0 ≤11.6.16', '13.2.0'], False),
  ('26.4.1', ['patch: 26.4-29'], None),
])
def test_euvd_affects(version, product_versions, expected):
  ranges = [euvd.VersionRange.parse(value) for value in product_versions]
  assert euvd.affects(version, [value for value in ranges if value]) is expected


@pytest.mark.parametrize(('product', 'expected'), [
  ('Nextcloud Server', True), ('Grafana OSS', True), ('Rocket.Chat', True), ('Nextcloud Android app', False),
  ('Red Hat build of Keycloak 26.6', False), ('nextcloud-talk', False),
])
def test_euvd_same_product(product, expected):
  assert euvd.same_product(product, ['nextcloud', 'grafana', 'RocketChat', 'keycloak']) is expected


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


@pytest.mark.parametrize(('version', 'expected'), [
  ('8.9.3', True),
  ('8.9.2', True),
  ('8.9.1', False),
  ('9.0.0', False),
  ('9.1.0', True),
  ('10.0.0', True),
  ('8.4.9', False),
])
def test_is_patched_with_backports(version, expected):
  assert is_patched(version, '>=9.1.0, >=9.0.1, >=8.9.2, >=8.8.3, >=8.7.3, >=8.6.5, >=8.5.6') is expected


def test_is_patched_without_patched_versions():
  assert is_patched('1.0.0', None) is False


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
  text = ('![x](https://evil.example/a?d=secret) [ok](https://github.com/a/b) //evil.example <img> '
          'https://gitlab.com/g/p https://codeberg.org/o/p')
  assert sanitize_markdown(text) == ('!\\[x]([link removed]) [ok](https://github.com/a/b) [link removed] &lt;img> '
                                     'https://gitlab.com/g/p https://codeberg.org/o/p')


def test_news_matching():
  terms = product_names('RocketChat/Rocket.Chat', SourceRepo(GITHUB, 'RocketChat/Rocket.Chat'))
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
