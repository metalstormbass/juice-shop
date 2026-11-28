"""Normalize Grype reports and reconcile findings for human review."""

import argparse
import hashlib
import json
import os
import re
from pathlib import Path


SEVERITIES = ('unknown', 'negligible', 'low', 'medium', 'high', 'critical')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'))


def fingerprint(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def normalize(report):
    if not isinstance(report.get('matches'), list):
        raise ValueError('Expected a Grype matches array')
    groups = {}
    for match in report['matches']:
        advisory = match['vulnerability']
        package = match['artifact']
        locations = sorted({location.get('accessPath') or location.get('path', '')
                            for location in package.get('locations') or []})
        purl = (package.get('purl') or '').split('#', 1)[0].split('?', 1)[0]
        purl_name, separator, _ = purl.rpartition('@')
        # Image IDs and layer hashes change between builds. Preserve layer data as evidence.
        identity = {
            'vulnerability_id': advisory['id'], 'namespace': advisory.get('namespace'),
            'package': package['name'], 'ecosystem': package['type'],
            'package_identity': (purl_name if separator else purl) or package['name'],
            'architecture': package.get('architecture'),
            'locations': locations,
        }
        finding_id = fingerprint(identity)
        installed = package['version']
        finding = groups.setdefault((finding_id, installed), {
            **identity, 'finding_id': finding_id, 'installed_version': installed,
            'observations': [],
        })
        observation = {
            'advisory': advisory, 'related_vulnerabilities': match.get('relatedVulnerabilities', []),
            'match_details': match.get('matchDetails', []), 'artifact': package,
        }
        if observation not in finding['observations']:
            finding['observations'].append(observation)
    for finding in groups.values():
        finding['observations'].sort(key=canonical)
        advisories = [item['advisory'] for item in finding['observations']]
        finding['fixed_versions'] = sorted({version for item in advisories
                                            for version in item.get('fix', {}).get('versions', [])})
        finding['severity'] = max((item.get('severity', 'unknown').lower() for item in advisories),
                                  key=severity_rank)
        finding['advisory_fingerprint'] = fingerprint(sorted({canonical({
            'advisory': item['advisory'],
            'related': sorted(item['related_vulnerabilities'], key=canonical),
        }) for item in finding['observations']}))
    return [groups[key] for key in sorted(groups)]


def severity_rank(severity):
    return SEVERITIES.index(severity) if severity in SEVERITIES else 0


def reconcile(current, base):
    def key(finding):
        return finding['finding_id'], finding['installed_version']

    def versions(findings):
        result = {}
        for finding in findings:
            result.setdefault(finding['finding_id'], set()).add(finding['installed_version'])
        return result

    previous = {key(finding): finding for finding in base} if base is not None else {}
    current_keys = {key(finding) for finding in current}
    previous_versions = versions(base or [])
    current_versions = versions(current)
    rows = []
    for finding in current:
        old = previous.get(key(finding))
        if base is None:
            status = 'UNKNOWN'
        elif finding['finding_id'] not in previous_versions:
            status = 'INTRODUCED'
        elif (old is None or old['advisory_fingerprint'] != finding['advisory_fingerprint']
              or previous_versions[finding['finding_id']] != current_versions[finding['finding_id']]):
            status = 'CHANGED'
        else:
            status = 'UNCHANGED'
        rows.append({**finding, 'comparison': status})
    rows.extend({**finding, 'comparison': 'NO_LONGER_OBSERVED'}
                for identity, finding in previous.items() if identity not in current_keys)
    return rows


def scan_identity(report):
    descriptor = report.get('descriptor', {})
    database = descriptor.get('db') or {}
    status = database.get('status') or {}
    if status.get('valid') is False or status.get('error'):
        return None
    provenance = status.get('checksum')
    if not provenance and all(status.get(field) for field in ('schemaVersion', 'built', 'from')):
        provenance = fingerprint([status['schemaVersion'], status['built'], status['from'],
                                  database.get('providers')])
    version = descriptor.get('version')
    source = report.get('source') or {}
    source_type = source.get('type')
    target = source.get('target')
    platform = ((target.get('os'), target.get('architecture'), target.get('variant'))
                if isinstance(target, dict) else None)
    if version and provenance and source_type and source_type != 'unknown':
        configuration = descriptor.get('configuration')
        if isinstance(configuration, dict):
            # The JSON destination differs by scan, but does not affect matching.
            configuration = {key: value for key, value in configuration.items() if key != 'file'}
        return version, provenance, source_type, platform, fingerprint(configuration)
    return None


def markdown_cell(value):
    return re.sub(r'[^a-zA-Z0-9 _@./:+-]', '?', str(value))[:200]


def main():
    if os.getenv('GITHUB_ACTIONS') != 'true':
        raise SystemExit('SCA reporting runs in GitHub Actions.')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('scan', type=Path)
    parser.add_argument('--base', type=Path)
    parser.add_argument('--base-commit')
    parser.add_argument('--commit', required=True)
    parser.add_argument('--target', required=True, help='Stable scan scope, such as juice-shop-image')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--summary', type=Path, required=True)
    parser.add_argument('--severity', choices=SEVERITIES, default='high')
    parser.add_argument('--vulnerability', help='Limit the review table to this advisory ID')
    parser.add_argument('--package', help='Limit the review table to this package name')
    parser.add_argument('--max-findings', type=int, default=25)
    args = parser.parse_args()
    if bool(args.base) != bool(args.base_commit):
        parser.error('--base and --base-commit must be provided together')
    if args.max_findings < 1:
        parser.error('Finding limit must be positive')

    report = json.loads(args.scan.read_text())
    head = normalize(report)
    base = None
    base_artifact = None
    reason = 'No base scan supplied'
    if args.base:
        base_report = json.loads(args.base.read_text())
        base_artifact = base_report.get('source')
        parsed_base = normalize(base_report)
        if scan_identity(report) and scan_identity(report) == scan_identity(base_report):
            base = parsed_base
            reason = 'Scanner version, configuration, database provenance, and source platform match'
        else:
            reason = 'Could not verify matching scanner version, configuration, database provenance, and source platform'
    rows = reconcile(head, base)
    eligible = [row for row in rows if row['comparison'] != 'NO_LONGER_OBSERVED'
                and severity_rank(row['severity']) >= severity_rank(args.severity)
                and (not args.vulnerability or row['vulnerability_id'].casefold() == args.vulnerability.casefold())
                and (not args.package or row['package'] == args.package)]
    eligible.sort(key=lambda row: (row['comparison'] != 'INTRODUCED', -severity_rank(row['severity']),
                                   row['finding_id'], row['installed_version']))
    visible = eligible[:args.max_findings]
    result = {'commit': args.commit, 'target': args.target, 'scanned_artifact': report.get('source'),
              'scanner_version': (report.get('descriptor') or {}).get('version'),
              'base_commit': args.base_commit, 'base_artifact': base_artifact,
              'comparison_basis': reason, 'findings': rows}
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    with args.summary.open('a') as summary:
        summary.write(f'\n## SCA review\n\n{reason}.\n\n')
        summary.write(f'- Raw Grype matches: {len(report["matches"])}\n- Normalized findings: {len(head)}\n')
        if base is not None:
            for label in ('INTRODUCED', 'CHANGED', 'UNCHANGED', 'NO_LONGER_OBSERVED'):
                summary.write(f'- {label.replace("_", " ").capitalize()}: '
                              f'{sum(row["comparison"] == label for row in rows)}\n')
        summary.write(f'- Queued for manual review at {args.severity} or higher: {len(eligible)}\n'
                      f'- Omitted from this table by the display limit: {len(eligible) - len(visible)}\n\n')
        summary.write('| Vulnerability | Package | Version | Severity | Comparison | Grype fix versions |\n'
                      '| --- | --- | --- | --- | --- | --- |\n')
        for row in visible:
            cells = [row[field] for field in
                     ('vulnerability_id', 'package', 'installed_version', 'severity', 'comparison')]
            cells.append(' '.join(row['fixed_versions']) or 'Unknown')
            summary.write('| ' + ' | '.join(map(markdown_cell, cells)) + ' |\n')


if __name__ == '__main__':
    main()
