import json

import fake_services
import pytest

from renovate_review_bot import cli


@pytest.fixture
def services(monkeypatch, tmp_path):
  return fake_services.install(monkeypatch, tmp_path)


def writes_to(services, method, path):
  return [body for write_method, write_path, body in services.writes if (write_method, write_path) == (method, path)]


def comment_state(body):
  return json.loads(body.split('renovate-triage-state: ')[1].split(' -->')[0])


def test_cron_triages_all_renovate_prs(services):
  cli.main([])

  [comment_7] = writes_to(services, 'PATCH', '/issues/comments/101')
  body = comment_7['body']
  assert '**Urgency**: 🔴 fixes remote code execution' in body
  assert 'the medium red flags no longer block' in body
  assert 'GHSA-aaaa (CVE-2026-1), GitHub: HIGH Remote code execution' in body
  assert '[Sicherheitslücke in Widget](https://www.heise.de/news/widget-1.html)' in body
  assert 'evil.example' not in body
  assert '&lt;b>' in body
  state = comment_state(body)
  assert state['supply'] == 'yellow'
  assert state['priority'] == 'Priority/High'
  assert state['releases']['acme/widget'] == {'release': True, 'sha': 'c11', 'tag': 'v1.1.0', 'version': 'v1.1.0'}
  assert writes_to(services, 'POST', '/issues/7/labels') == [{'labels': ['Priority/High']}]
  assert writes_to(services, 'DELETE', '/issues/7/labels/31') == [None]

  [comment_8] = writes_to(services, 'POST', '/issues/8/comments')
  assert '**Urgency**: 🟢 routine update' in comment_8['body']
  assert writes_to(services, 'POST', '/issues/8/labels') == [{'labels': ['Priority/Low']}]
  assert not [write for write in services.writes if '/9' in write[1]]


def test_euvd_vulnerabilities_of_the_product(services):
  cli.main([])

  [comment] = writes_to(services, 'POST', '/issues/8/comments')
  body = comment['body']
  assert '- example/gadget: EUVD-2026-1 (CVE-2026-9), EUVD: CVSS 9.8 Gadget allows RCE.' in body
  assert 'EUVD lists vulnerabilities that still affect the new version: EUVD-2026-2' in body
  assert 'EUVD-2026-3' not in body
  assert comment_state(body)['advisories'] == ['EUVD-2026-1']


def test_rate_limited_euvd_requests_are_retried(services, monkeypatch, capsys):
  sleeps = []
  monkeypatch.setattr('time.sleep', sleeps.append)
  handle = services.handle
  rate_limited = {'remaining': 2}

  def handle_with_rate_limit(method, url, params=None, json_body=None):
    if url == fake_services.EUVD and rate_limited['remaining']:
      rate_limited['remaining'] -= 1
      return 429, {'error': 'Too many concurrent search requests. Please try again shortly.'}
    return handle(method, url, params, json_body)

  services.handle = handle_with_rate_limit

  cli.main([])

  assert sleeps == [5, 15]
  assert 'Warning' not in capsys.readouterr().err
  [comment] = writes_to(services, 'POST', '/issues/8/comments')
  assert 'EUVD-2026-1 (CVE-2026-9)' in comment['body']


def test_failed_llm_requests_are_retried(services, monkeypatch, capsys):
  sleeps = []
  monkeypatch.setattr('time.sleep', sleeps.append)
  handle = services.handle
  failures = {'remaining': 2}

  def handle_with_failures(method, url, params=None, json_body=None):
    if url == fake_services.LLM_URL and failures['remaining']:
      failures['remaining'] -= 1
      return 500, {'error': {'code': 500, 'message': 'The model produced output that does not match the expected '
                                                     'peg-native format'}}
    return handle(method, url, params, json_body)

  services.handle = handle_with_failures

  cli.main([])

  assert sleeps == [5, 15]
  assert 'OpenAI-compatible API returned HTTP 500' in capsys.readouterr().out
  [comment] = writes_to(services, 'PATCH', '/issues/comments/101')
  assert '**Urgency**: 🔴 fixes remote code execution' in comment['body']


def test_gitlab_source_issues_and_llm_tools(services):
  cli.main([])

  [comment] = writes_to(services, 'POST', '/issues/10/comments')
  assert '[group/tool](https://gitlab.com/group/sub/tool)' in comment['body']
  assert 'Supply-chain checks are only available for GitHub, skipped for https://gitlab.com/group/sub/tool' in (
    comment['body'])

  request = next(r for r in services.llm_requests if 'gitlab.com/group/sub/tool' in r['messages'][1]['content'])
  user_message = request['messages'][1]['content']
  assert 'gitlab.com/group/sub/tool!3: Fix token check [labels: security]' in user_message
  assert 'gitlab.com/group/sub/tool#4: Token bypass [labels: -]' in user_message
  merge_request, other_repo, euvd_search = [m['content'] for m in request['messages'] if m['role'] == 'tool']
  assert merge_request.startswith('Title: Fix token check\n\nState: merged')
  assert other_repo == 'error: repo must be one of gitlab.com/group/sub/tool'
  assert 'EUVD-2026-3 (-), CVSS ?, published ?\n  affected: Gadget Android app 0 <3.0' in euvd_search


def test_codeberg_issues(services):
  from renovate_review_bot.github import GitHub
  from renovate_review_bot.sources import IssueRef, IssueSources, SourceRepo

  repo = SourceRepo.from_url('https://codeberg.org/owner/project/releases/tag/v1')
  issue = IssueSources(GitHub('')).fetch(IssueRef(repo, 2), with_comments=True)

  assert issue.title == 'Codeberg bug'
  assert issue.labels == ['bug']
  assert issue.comments == [('dev', 'Confirmed')]


def test_token_without_read_user_scope_uses_the_pr_author(services, capsys):
  handle = services.handle

  def without_read_user(method, url, params=None, json_body=None):
    if url == f'{fake_services.FORGE}/user':
      return 403, {'message': 'token does not have at least one of required scope(s): [read:user]'}
    return handle(method, url, params, json_body)

  services.handle = without_read_user

  cli.main([])

  assert 'Warning' not in capsys.readouterr().err
  assert writes_to(services, 'PATCH', '/issues/comments/101')
  assert writes_to(services, 'DELETE', '/issues/7/labels/31') == [None]


def test_young_release_with_red_flags_is_blocked(services):
  published = fake_services._iso(0.05)
  services.get_routes[f'{fake_services.GITHUB}/releases/tags/v1.1.0']['published_at'] = published
  services.get_routes[f'{fake_services.GITHUB}/commits/c11']['commit']['committer']['date'] = published

  cli.main([])

  [comment] = writes_to(services, 'PATCH', '/issues/comments/101')
  assert '**Supply chain**: ❌' in comment['body']
  assert comment_state(comment['body'])['priority'] is None
  assert writes_to(services, 'POST', '/issues/7/labels') == [{'labels': ['blocked']}]
  assert writes_to(services, 'DELETE', '/issues/7/labels/31') == [None]


def test_dry_run_writes_nothing(services, capsys):
  cli.main(['--pr', '7', '--dry-run'])

  assert services.writes == []
  assert '--- comment for PR #7 (dry run) ---' in capsys.readouterr().out


def test_unchanged_pull_request_is_skipped(services, monkeypatch, capsys):
  monkeypatch.setenv('CI_PIPELINE_EVENT', 'pull_request')
  monkeypatch.setenv('CI_COMMIT_PULL_REQUEST', '8')
  previous = {'supply': 'unchecked', 'signals': [], 'advisories': ['EUVD-2026-1'],
              'versions': ['example/gadget:2.0->2.1'], 'releases': {}, 'news': []}
  services.get_routes[f'{fake_services.REPO}/issues/8/comments'] = [
    {'id': 5, 'user': {'login': 'renovate-bot'},
     'body': f'<!-- renovate-triage -->\n<!-- renovate-triage-state: {json.dumps(previous)} -->'},
  ]

  cli.main([])

  assert services.writes == []
  assert 'versions and findings unchanged, skipping' in capsys.readouterr().out


def test_missing_configuration_does_not_fail(monkeypatch, capsys):
  monkeypatch.delenv('CI_FORGE_URL', raising=False)

  cli.main([])

  assert "'CI_FORGE_URL' is not set" in capsys.readouterr().err
