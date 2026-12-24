'''Chat with an OpenAI-compatible API, read-only tools for the model and parsing of its answer.'''

import dataclasses
import json
import re
import time
import urllib.parse

import requests

from . import euvd
from .api import retry_after
from .repository import format_grep
from .sources import ALL_HOSTS, IssueRef
from .util import log_block, now_utc, truncate, warn

MAX_TOOL_ROUNDS = 12
MAX_TOOL_OUTPUT = 12_000
MAX_ISSUE_BODY_CHARS = 6_000
MAX_ISSUE_COMMENT_CHARS = 1_500
MAX_EUVD_QUERY_LENGTH = 100
RETRY_DELAYS = (5, 15)  # seconds before each retry of a failed LLM request
RETRY_STATUSES = {429, 500, 502, 503, 504}
ALLOWED_LINK_HOSTS = {*ALL_HOSTS, 'redirect.github.com'}
URL_RE = re.compile(r'(?<![\w/])(?:[a-z][a-z0-9+.-]*:)?//[^\s)\]>"\'<]*', re.IGNORECASE)

TOOLS = [
  {
    'type': 'function',
    'function': {
      'name': 'grep_repo',
      'description': 'Search our repository. Returns up to 100 matching lines as path:line: text.',
      'parameters': {
        'type': 'object',
        'properties': {
          'pattern': {'type': 'string', 'description': 'Text to search for (case-insensitive).'},
          'regex': {'type': 'boolean', 'description': 'Treat pattern as a Python regular expression.'},
          'path': {'type': 'string', 'description': 'Only search below this directory.'},
        },
        'required': ['pattern'],
      },
    },
  },
  {
    'type': 'function',
    'function': {
      'name': 'read_file',
      'description': 'Read lines of a file in our repository (at most 300 lines per call).',
      'parameters': {
        'type': 'object',
        'properties': {
          'path': {'type': 'string'},
          'start_line': {'type': 'integer'},
          'end_line': {'type': 'integer'},
        },
        'required': ['path'],
      },
    },
  },
  {
    'type': 'function',
    'function': {
      'name': 'fetch_issue',
      'description': "Fetch an issue or pull request (merge request on GitLab) of the updated package's source "
                     'repository on GitHub, GitLab or Codeberg.',
      'parameters': {
        'type': 'object',
        'properties': {
          'repo': {'type': 'string', 'description': 'Must be one of the source repositories of this update.'},
          'number': {'type': 'integer'},
          'kind': {'type': 'string', 'enum': ['issue', 'pull_request'], 'description': 'Default: issue.'},
        },
        'required': ['repo', 'number'],
      },
    },
  },
  {
    'type': 'function',
    'function': {
      'name': 'search_euvd',
      'description': 'Search the European Vulnerability Database for vulnerabilities of a product, e.g. when the '
                     'product name differs from the package name. Every word must appear in the product name.',
      'parameters': {
        'type': 'object',
        'properties': {
          'product': {'type': 'string', 'description': 'Product name, e.g. "Wiki.js".'},
          'vendor': {'type': 'string', 'description': 'Optional vendor name.'},
        },
        'required': ['product'],
      },
    },
  },
]


class Tools:
  '''Runs the tool calls of the model. Issues can only be fetched from the source repositories of the update.'''

  def __init__(self, repository, clients, allowed_repos):
    self.repository = repository
    self.clients = clients
    self.allowed = {}
    for repo in filter(None, allowed_repos):
      for key in (repo.name, repo.url, f'{repo.host}/{repo.path}'):
        self.allowed[key.lower()] = repo

  def __call__(self, name, args):
    handler = {
      'grep_repo': self.grep_repo,
      'read_file': self.read_file,
      'fetch_issue': self.fetch_issue,
      'search_euvd': self.search_euvd,
    }.get(name)
    return handler(args) if handler else f'error: unknown tool {name}'

  def grep_repo(self, args):
    results = self.repository.grep(str(args.get('pattern', '')), bool(args.get('regex')), str(args.get('path', '')))
    return format_grep(results)

  def read_file(self, args):
    try:
      return self.repository.read(str(args.get('path', '')), args.get('start_line'), args.get('end_line'))
    except (TypeError, ValueError):
      return 'error: invalid line numbers'

  def fetch_issue(self, args):
    repo = self.allowed.get(str(args.get('repo', '')).strip().rstrip('/').lower())
    try:
      number = int(args.get('number'))
    except (TypeError, ValueError):
      return 'error: invalid number'
    if not repo:
      names = sorted({repo.name for repo in self.allowed.values()})
      return f'error: repo must be one of {", ".join(names) or "none"}'
    issue = self.clients.issues.fetch(IssueRef(repo, number, args.get('kind') == 'pull_request'), with_comments=True)
    if not issue:
      return 'error: not found'
    parts = [
      f'Title: {issue.title}',
      f'State: {issue.state}',
      f'Labels: {", ".join(issue.labels)}',
      f'Body:\n{truncate(issue.body, MAX_ISSUE_BODY_CHARS)}',
    ]
    for author, text in issue.comments:
      parts.append(f'Comment by {author}:\n{truncate(text, MAX_ISSUE_COMMENT_CHARS)}')
    return '\n\n'.join(parts)

  def search_euvd(self, args):
    product = ' '.join(str(args.get('product', '')).split())[:MAX_EUVD_QUERY_LENGTH]
    vendor = ' '.join(str(args.get('vendor') or '').split())[:MAX_EUVD_QUERY_LENGTH]
    if not product:
      return 'error: product is required'
    return euvd.format_search(self.clients.euvd.search(product, vendor))


class LlmClient:
  def __init__(self, settings):
    self.model = settings.model
    self.url = f'{settings.base_url}/chat/completions'
    self.session = requests.Session()
    self.session.headers.update({'Authorization': f'Bearer {settings.api_key}', 'Content-Type': 'application/json'})

  def complete(self, messages, tools):
    '''Let the model call tools until it answers. Returns the answer, None if the API fails.'''
    messages = list(messages)
    use_tools = True
    for round_number in range(MAX_TOOL_ROUNDS + 1):
      payload = {'model': self.model, 'messages': messages}
      if use_tools:
        payload['tools'] = TOOLS
        if round_number == MAX_TOOL_ROUNDS:
          payload['tool_choice'] = 'none'
      started = now_utc()
      try:
        response = self._post_with_retries(payload)
      except requests.RequestException as exc:
        warn(f'Could not reach the OpenAI-compatible API: {exc}')
        return None
      seconds = (now_utc() - started).total_seconds()
      if response.status_code == 400 and use_tools and round_number == 0:
        warn('The API rejected tool use, continuing without tools.')
        use_tools = False
        continue
      if response.status_code != 200:
        warn(f'The OpenAI-compatible API returned HTTP {response.status_code}: {response.text[:200]}')
        return None
      data = response.json()
      choice = (data.get('choices') or [{}])[0]
      message = choice.get('message', {})
      calls = message.get('tool_calls') or []
      usage = data.get('usage') or {}
      print(f'  LLM round {round_number + 1}: {seconds:.1f} s, {usage.get("prompt_tokens", "?")} prompt / '
            f'{usage.get("completion_tokens", "?")} completion tokens, finish: {choice.get("finish_reason")}, '
            f'{len(calls)} tool call(s)')
      content = message.get('content') or ''
      if not calls:
        return content.strip()
      if content.strip():
        log_block('  LLM note:', content)
      messages.append({'role': 'assistant', 'content': content, 'tool_calls': calls})
      messages.extend(_run_tool_call(call, tools) for call in calls)
    warn(f'LLM gave no answer within {MAX_TOOL_ROUNDS + 1} rounds.')
    return None

  def _post_with_retries(self, payload):
    '''Retry transient failures, e.g. llama.cpp answering HTTP 500 when it cannot parse the sampled output.'''
    for delay in (*RETRY_DELAYS, None):
      try:
        response = self.session.post(self.url, json=payload, timeout=300)
      except requests.ConnectionError as exc:
        if delay is None:
          raise
        problem = f'failed: {exc}'
      else:
        if response.status_code not in RETRY_STATUSES or delay is None:
          return response
        delay = retry_after(response) or delay
        problem = f'returned HTTP {response.status_code}: {response.text[:200]}'
      print(f'  The OpenAI-compatible API {problem}, retrying in {delay} s.')
      time.sleep(delay)
    return response


def _run_tool_call(call, tools):
  function = call.get('function', {})
  try:
    args = json.loads(function.get('arguments') or '{}')
  except json.JSONDecodeError:
    args = {}
  result = tools(function.get('name', ''), args if isinstance(args, dict) else {})
  first_line = result.splitlines()[0][:100] if result else ''
  print(f'    tool {function.get("name")}({json.dumps(args, ensure_ascii=False)[:150]}) '
        f'-> {len(result.splitlines())} lines, {len(result)} chars: {first_line}')
  return {'role': 'tool', 'tool_call_id': call.get('id', ''), 'content': truncate(result, MAX_TOOL_OUTPUT)}


@dataclasses.dataclass(frozen=True)
class Assessment:
  level: str | None = None  # high, medium, low; None if the answer has no URGENCY line
  reason: str = ''
  text: str = ''  # sanitized Markdown below the URGENCY line


def parse_assessment(text):
  lines = sanitize_markdown(text or '').strip().splitlines()
  if not lines:
    return Assessment()
  match = re.match(r'\W*URGENCY:\s*(high|medium|low)\b\W*(.*)', lines[0], re.IGNORECASE)
  if not match:
    return Assessment(text='\n'.join(lines).strip())
  return Assessment(match.group(1).lower(), match.group(2).strip(), '\n'.join(lines[1:]).strip())


def sanitize_markdown(text):
  '''Keep untrusted LLM output from loading or linking external URLs (e.g. to leak repository content).'''
  text = text.replace('<', '&lt;').replace('![', '!\\[')

  def check_url(match):
    url = match.group(0)
    host = urllib.parse.urlsplit(url if ':' in url else 'https:' + url).hostname
    return url if (host or '').lower() in ALLOWED_LINK_HOSTS else '[link removed]'

  return URL_RE.sub(check_url, text)
