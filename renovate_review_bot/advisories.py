'''Security advisories fixed by an update, from OSV and GitHub.'''

from . import osv
from .findings import HARD, INFO, Advisory
from .versions import in_range, is_patched, strip_version_prefix


def check_osv(findings, update, datasource, old_sha, new_sha):
  '''Flag malicious packages, list remaining vulnerabilities and record the fixed ones.'''
  old_vulns, new_vulns = _osv_vulns(update, datasource, old_sha, new_sha)
  new_ids = {vuln['id'] for vuln in new_vulns}
  for vuln in new_vulns:
    if vuln['id'].startswith('MAL-'):
      findings.add(HARD, 'malicious', f'OSV lists the new version as malicious: {vuln["id"]}')
  remaining = [vuln['id'] for vuln in new_vulns if not vuln['id'].startswith('MAL-')]
  if remaining:
    findings.add(INFO, 'remaining-vulns', f'Known vulnerabilities still affecting the new version: {", ".join(remaining[:8])}')
  for vuln in old_vulns:
    if vuln['id'] not in new_ids:
      findings.advisories.append(_osv_advisory(vuln))


def check_github_advisories(findings, github, repo, old_version, new_version):
  '''Record GitHub advisories of the source repository that affect the old version but not the new one.'''
  if not old_version:
    return
  advisories = github.get(f'/repos/{repo}/security-advisories', {'per_page': 100, 'state': 'published'})
  known = {advisory_id for advisory in findings.advisories for advisory_id in advisory.ids}
  for advisory in advisories if isinstance(advisories, list) else []:
    vulns = advisory.get('vulnerabilities') or []
    old_affected = any(_affects(old_version, vuln) for vuln in vulns)
    new_affected = any(_affects(new_version, vuln, unknown=True) for vuln in vulns)
    if not old_affected or new_affected:
      continue
    if advisory.get('ghsa_id') in known or advisory.get('cve_id') in known:
      continue
    findings.advisories.append(Advisory(
      id=advisory.get('ghsa_id', ''),
      aliases=(advisory['cve_id'],) if advisory.get('cve_id') else (),
      summary=f'{(advisory.get("severity") or "").upper()} {advisory.get("summary", "")}'.strip()[:160],
      source='GitHub',
    ))


def _affects(version, vuln, unknown=False):
  '''Whether a GitHub advisory vulnerability affects the version; `unknown` if its range cannot be parsed.'''
  if is_patched(version, vuln.get('patched_versions')):
    return False
  affected = in_range(version, vuln.get('vulnerable_version_range'))
  return unknown if affected is None else affected


def _osv_vulns(update, datasource, old_sha, new_sha):
  '''(old, new) vulnerabilities by package version, or by commit for packages without an OSV ecosystem.'''
  ecosystem = osv.ECOSYSTEMS.get(datasource)
  old_vulns = new_vulns = None
  if ecosystem and update.new:
    new_vulns = osv.query_package(update.name, ecosystem, strip_version_prefix(update.new))
    if update.old:
      old_vulns = osv.query_package(update.name, ecosystem, strip_version_prefix(update.old))
  elif new_sha:
    new_vulns = osv.query_commit(new_sha)
    if old_sha:
      old_vulns = osv.query_commit(old_sha)
  return old_vulns or [], new_vulns or []


def _osv_advisory(vuln):
  summary_lines = (vuln.get('summary') or vuln.get('details') or '').strip().splitlines()
  return Advisory(
    id=vuln.get('id', ''),
    aliases=tuple(alias for alias in vuln.get('aliases', []) if alias.startswith(('CVE-', 'GHSA-'))),
    summary=summary_lines[0][:160] if summary_lines else '',
    source='OSV',
  )
