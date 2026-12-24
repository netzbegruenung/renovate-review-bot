'''Fake Forgejo, GitHub, OSV, heise and LLM APIs for end-to-end tests.

Scenario (cron run over three open PRs):
  #7  acme/widget v1.0.0 -> v1.1.0, released 10 days ago with several medium red flags and a fixed advisory;
      an earlier triage comment exists and the bot added "Priority/Low" before.
  #8  docker image example/gadget 2.0 -> 2.1 without GitHub source.
  #9  not a Renovate PR.
'''

import datetime
import json
import urllib.parse

import requests

FORGE = 'https://git.example.org/api/v1'
REPO = f'{FORGE}/repos/org/salt'
GITHUB = 'https://api.github.com/repos/acme/widget'
LLM_URL = 'https://llm.example.org/v1/chat/completions'

ENV = {
  'CI_FORGE_URL': 'https://git.example.org',
  'CI_REPO_OWNER': 'org',
  'CI_REPO_NAME': 'salt',
  'CI_PIPELINE_EVENT': 'cron',
  'RENOVATE_API_TOKEN': 'forge-token',
  'GITHUB_TOKEN': 'github-token',
  'OPENAI_API_KEY': 'llm-key',
  'OPENAI_API_BASE_URL': 'https://llm.example.org/v1',
  'OPENAI_API_MODEL': 'test-model',
  'TRIAGE_REPO_DESCRIPTION': 'a test repository.',
}

REPO_FILES = {
  'pillars/widget.sls': "widget:\n  # renovate: datasource=github-releases depName=acme/widget\n  version: 'v1.1.0'\n",
  'states/gadget/compose.yml': 'services:\n  gadget:\n    image: example/gadget:2.1\n',
}


def _iso(days_ago):
  time = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days_ago)
  return time.strftime('%Y-%m-%dT%H:%M:%SZ')


PR_7_BODY = '''This PR contains the following updates:

| Package | Type | Update | Change |
|---|---|---|---|
| [acme/widget](https://github.com/acme/widget) | | minor | `v1.0.0` -> `v1.1.0` |

<!-- renovate-debug: hidden -->
### Release Notes
[Compare Source](https://github.com/acme/widget/compare/v1.0.0...v1.1.0)
Fixes https://github.com/acme/widget/issues/5
'''

PR_8_BODY = '''| Package | Update | Change |
|---|---|---|
| example/gadget | minor | `2.0` -> `2.1` |
'''

OLD_STATE = {'supply': 'green', 'priority': 'Priority/Low', 'versions': ['acme/widget:v1.0.0->v1.0.9']}

FEED = f'''<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>heise-1</id>
    <title>Sicherheitslücke in Widget</title>
    <summary>&lt;p&gt;Angreifer können Widget kompromittieren.&lt;/p&gt;</summary>
    <link href="https://www.heise.de/news/widget-1.html"/>
    <published>{_iso(1)}</published>
  </entry>
  <entry>
    <id>heise-2</id>
    <title>Unrelated</title>
    <summary>Nothing</summary>
    <link href="https://evil.example/x"/>
    <published>{_iso(1)}</published>
  </entry>
</feed>'''


class FakeServices:
  def __init__(self):
    self.writes = []
    self.llm_requests = []
    now_minus_10 = _iso(10)
    self.get_routes = {
      f'{FORGE}/user': {'login': 'renovate-bot'},
      f'{REPO}/pulls': [self.pr(7, PR_7_BODY, labels=[{'id': 31, 'name': 'Priority/Low'}]), self.pr(8, PR_8_BODY),
                        {'number': 9, 'title': 'Manual change', 'head': {'ref': 'feature'}, 'user': {'login': 'dev'}}],
      f'{REPO}/issues/7/comments': [
        {'id': 100, 'user': {'login': 'someone'}, 'body': 'LGTM'},
        {'id': 101, 'user': {'login': 'renovate-bot'},
         'body': f'<!-- renovate-triage -->\n<!-- renovate-triage-state: {json.dumps(OLD_STATE)} -->\nold'},
      ],
      f'{REPO}/issues/8/comments': [],
      f'{REPO}/pulls/7/files': [{'filename': 'pillars/widget.sls'}],
      f'{REPO}/pulls/8/files': [{'filename': 'states/gadget/compose.yml'}],
      f'{REPO}/issues/7/timeline': [
        {'id': 1, 'type': 'label', 'body': '1', 'label': {'name': 'Priority/Low'}, 'user': {'login': 'renovate-bot'}},
      ],
      GITHUB: {'default_branch': 'main'},
      f'{GITHUB}/git/ref/tags/v1.1.0': {'object': {'type': 'tag', 'sha': 't11'}},
      f'{GITHUB}/git/tags/t11': {'object': {'type': 'commit', 'sha': 'c11'}, 'tagger': {'date': now_minus_10},
                                 'verification': {'verified': False}},
      f'{GITHUB}/git/ref/tags/v1.0.0': {'object': {'type': 'tag', 'sha': 't10'}},
      f'{GITHUB}/git/tags/t10': {'object': {'type': 'commit', 'sha': 'c10'}, 'verification': {'verified': True}},
      f'{GITHUB}/commits/c11': {'commit': {'committer': {'date': now_minus_10}, 'verification': {'verified': True}}},
      f'{GITHUB}/commits/c10': {'commit': {'committer': {'date': _iso(60)}, 'verification': {'verified': True}}},
      f'{GITHUB}/releases/tags/v1.1.0': {'id': 2, 'published_at': now_minus_10, 'author': {'login': 'mallory'},
                                         'body': 'Fixes https://github.com/acme/widget/issues/5', 'assets': []},
      f'{GITHUB}/releases/tags/v1.0.0': {'id': 1, 'body': 'old notes', 'assets': [{'name': 'widget.tar.gz.sig'}]},
      f'{GITHUB}/releases': [{'id': n, 'author': {'login': 'alice'}} for n in (1, 3, 4, 5)],
      f'{GITHUB}/compare/main...c11': {'status': 'identical'},
      f'{GITHUB}/compare/c10...c11': {
        'status': 'ahead', 'total_commits': 2,
        'commits': [{'sha': 's1', 'author': {'login': 'newbie'}}, {'sha': 's2', 'author': {'login': 'alice'}}],
        'files': [{'filename': '.github/workflows/ci.yml', 'status': 'modified', 'changes': 3, 'patch': '+x'},
                  {'filename': 'lib/blob.so', 'status': 'added', 'changes': 0}],
      },
      f'{GITHUB}/commits/s1': {'files': [{'filename': '.github/workflows/ci.yml'}]},
      f'{GITHUB}/security-advisories': [
        {'ghsa_id': 'GHSA-aaaa', 'cve_id': 'CVE-2026-1', 'severity': 'high', 'summary': 'Remote code execution',
         'vulnerabilities': [{'vulnerable_version_range': '< 1.1.0'}]},
        {'ghsa_id': 'GHSA-bbbb', 'severity': 'low', 'summary': 'Fixed by OSV already',
         'vulnerabilities': [{'vulnerable_version_range': '>= 1.0.0, < 1.1.0'}]},
      ],
      f'{GITHUB}/issues/5': {'title': 'Crash on input', 'state': 'closed', 'labels': [{'name': 'security'}],
                             'body': 'Details'},
      f'{GITHUB}/issues/5/comments': [{'user': {'login': 'alice'}, 'body': 'Fixed'}],
      'https://www.heise.de/security/Alerts/feed.xml': FEED.encode(),
    }
    for pr in self.get_routes[f'{REPO}/pulls']:
      self.get_routes[f'{REPO}/pulls/{pr["number"]}'] = pr

  @staticmethod
  def pr(number, body, labels=()):
    return {'number': number, 'title': f'Update PR {number}', 'body': body, 'head': {'ref': f'renovate/pr-{number}'},
            'user': {'login': 'renovate-bot'}, 'labels': list(labels)}

  def handle(self, method, url, params=None, json_body=None):
    path = urllib.parse.urlsplit(url)._replace(query='').geturl()
    if method == 'GET':
      return self._get(path, params or {})
    if method == 'POST' and path == 'https://api.osv.dev/v1/query':
      vulns = {'c10': [{'id': 'GHSA-bbbb', 'aliases': ['CVE-2026-2'], 'summary': 'Old bug\nmore'}],
               'c11': [{'id': 'GHSA-cccc'}]}
      return 200, {'vulns': vulns.get(json_body.get('commit'), [])}
    if method == 'POST' and path == LLM_URL:
      self.llm_requests.append(json_body)
      return 200, self._llm(json_body)
    self.writes.append((method, path.removeprefix(REPO), json_body))
    if method == 'POST' and path.endswith('/labels'):
      return 200, [{'name': name} for name in json_body['labels']]
    return (204, None) if method == 'DELETE' else (201, {'id': 1})

  def _get(self, path, params):
    if path == f'{GITHUB}/commits' and params.get('author'):
      return 200, ([] if params['author'] == 'newbie' else [{'sha': 'x'}])
    if path.startswith(FORGE) and params.get('page', 1) > 1:
      return 200, []
    if path not in self.get_routes:
      return 404, {'message': 'Not Found'}
    return 200, self.get_routes[path]

  def _llm(self, payload):
    messages = payload['messages']
    if messages[-1]['role'] == 'user':
      call = {'id': 'call-1', 'type': 'function',
              'function': {'name': 'grep_repo', 'arguments': json.dumps({'pattern': 'version'})}}
      message = {'role': 'assistant', 'content': 'Looking.', 'tool_calls': [call]}
    elif 'acme/widget' in messages[1]['content']:
      message = {'role': 'assistant', 'content': (
        'URGENCY: high - fixes remote code execution\n\n**Usage**\n- pillars/widget.sls <b>x</b>\n\n'
        '**Relevant changes**\n- https://github.com/acme/widget/issues/5 and ![img](https://evil.example/leak)')}
    else:
      message = {'role': 'assistant', 'content': 'URGENCY: low - routine update\n\n**Usage**\n- gadget'}
    return {'choices': [{'message': message, 'finish_reason': 'stop'}],
            'usage': {'prompt_tokens': 10, 'completion_tokens': 5}}

  def session_request(self, method, url, params=None, data=None, headers=None, json=None, **kwargs):
    status, body = self.handle(method.upper(), url, params, json)
    response = requests.Response()
    response.status_code = status
    response.url = url
    response._content = body if isinstance(body, bytes) else (b'' if body is None else _json_bytes(body))
    response.encoding = 'utf-8'
    return response


def _json_bytes(value):
  return json.dumps(value).encode()


def install(monkeypatch, tmp_path):
  '''Patch the HTTP layer and environment, create the repository checkout. Returns the FakeServices.'''
  services = FakeServices()
  monkeypatch.setattr(requests.Session, 'request',
                      lambda session, *args, **kwargs: services.session_request(*args, **kwargs))
  for path, content in REPO_FILES.items():
    (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / path).write_text(content)
  for name, value in {**ENV, 'TRIAGE_REPO_PATH': str(tmp_path)}.items():
    monkeypatch.setenv(name, value)
  return services
