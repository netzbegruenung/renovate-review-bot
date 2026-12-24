'''Read-only access to the checked out repository, also offered to the LLM as tools.'''

import os
import re

SKIP_DIRS = {'.git', '__pycache__', 'node_modules'}
MAX_FILE_BYTES = 1_000_000
MAX_PATTERN_LENGTH = 200
MAX_LINE_LENGTH = 300
DEFAULT_READ_LINES = 200
MAX_READ_LINES = 300


class Repository:
  def __init__(self, root):
    self.root = os.path.realpath(root)
    self._files = None

  @property
  def files(self):
    '''Text files as {relative path: lines}, loaded on first use.'''
    if self._files is None:
      self._files = dict(self._load_text_files())
    return self._files

  def grep(self, pattern, regex=False, path='', max_results=100):
    '''Case-insensitive search, returns (path, line number, line) tuples.'''
    if not pattern or len(pattern) > MAX_PATTERN_LENGTH:
      return []
    try:
      matcher = re.compile(pattern if regex else re.escape(pattern), re.IGNORECASE)
    except re.error:
      return []
    prefix = (path or '').strip('/')
    results = []
    for file_path, lines in self.files.items():
      if prefix and not (file_path == prefix or file_path.startswith(prefix + '/')):
        continue
      for number, line in enumerate(lines, 1):
        if matcher.search(line):
          results.append((file_path, number, line.strip()[:MAX_LINE_LENGTH]))
          if len(results) >= max_results:
            return results
    return results

  def read(self, path, start_line=1, end_line=None):
    '''Numbered lines of a file, or an error message for the LLM.'''
    full_path = os.path.realpath(os.path.join(self.root, path or ''))
    relative = os.path.relpath(full_path, self.root)
    if relative.startswith('..') or relative.split(os.sep)[0] in SKIP_DIRS:
      return 'error: path outside of the repository'
    lines = self.files.get(relative)
    if lines is None:
      return 'error: file not found or binary'
    start = max(1, int(start_line or 1))
    end = min(len(lines), int(end_line or start + DEFAULT_READ_LINES - 1), start + MAX_READ_LINES - 1)
    return '\n'.join(f'{number}: {lines[number - 1]}' for number in range(start, end + 1)) or 'empty file'

  def _load_text_files(self):
    for root, dirs, files in os.walk(self.root):
      dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
      for name in sorted(files):
        path = os.path.join(root, name)
        try:
          if os.path.getsize(path) > MAX_FILE_BYTES:
            continue
          with open(path, 'rb') as handle:
            data = handle.read()
        except OSError:
          continue
        if b'\0' in data[:2048]:
          continue
        yield os.path.relpath(path, self.root), data.decode(errors='replace').splitlines()


def format_grep(results):
  if not results:
    return 'no matches'
  return '\n'.join(f'{path}:{number}: {text}' for path, number, text in results)
