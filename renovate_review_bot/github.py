'''Read-only GitHub REST client.'''

from .api import JsonApi

API_URL = 'https://api.github.com'


class GitHub(JsonApi):
  def __init__(self, token):
    headers = {'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28'}
    if token:
      headers['Authorization'] = f'Bearer {token}'
    super().__init__('GitHub', API_URL, headers)
