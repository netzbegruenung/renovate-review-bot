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
  previous = {'supply': 'unchecked', 'signals': [], 'advisories': [], 'versions': ['example/gadget:2.0->2.1'],
              'releases': {}, 'news': []}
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
