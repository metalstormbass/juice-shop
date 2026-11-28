"""Render advisory SCA records as a bounded pull request comment."""

from html import escape
import json
import os
from pathlib import Path
import re
import sys

MARKER = '<!-- juice-sca-fix-review -->'


def safe(value, limit=750):
    value = ' '.join(str(value).split())[:limit]
    return '<code>' + escape(value).replace('@', '&#64;') + '</code>'


def render(report, commit):
    if not re.fullmatch('[a-f0-9]{40}', commit) or report['commit'] != commit:
        raise ValueError('AI report commit mismatch')
    records = report['records']
    lines = [
        MARKER, '## Grype SCA fix review', '',
        f'Reviewed {len(records)} findings at {safe(report["minimum_severity"])} or above. '
        f'{max(0, report["eligible_findings"] - len(records))} deferred by the finding limit.',
        f'Scanned merge commit {safe(commit)}. Proposed fixes require human review and validation.', '',
    ]
    if not records:
        lines.append('No findings matched the configured review threshold.')
    for record in records[:10]:
        lines.extend([
            f'### {safe(record["vulnerability_id"], 100)} · {safe(record["package"], 100)} '
            f'{safe(record["installed_version"], 100)}',
            f'- Grype severity {safe(record["severity"])} · PR comparison {safe(record["comparison"])}',
        ])
        if record['fixed_versions']:
            lines.append('- Grype fix versions ' + safe(', '.join(record['fixed_versions'])))
        if record['status'] == 'INCONCLUSIVE':
            lines.extend(['- AI review inconclusive. See the workflow artifact and review manually.', ''])
            continue
        assessment = record['assessment']
        lines.append('- Application usage ' + safe(assessment['application_usage']))
        lines.append('- Deployment context ' + safe(assessment['deployment_context']))
        for option in assessment['remediation_options'][:2]:
            version = f' {safe(option["candidate_version"])}' if option['candidate_version'] else ''
            lines.append(f'- **{safe(option["strategy"].replace("_", " "))}**{version} '
                         f'{safe(option["rationale"])}')
            if option['compatibility_checks']:
                lines.append('  - Checks to run ' + safe('; '.join(option['compatibility_checks'])))
        refs = record['evidence'].get('references', {}).get('static_import_locations', [])
        if refs:
            lines.append('- Import references ' + ', '.join(safe(f'{ref["path"]}:{ref["line"]}', 140)
                                                            for ref in refs[:3]))
        if assessment['missing_evidence']:
            lines.append('- Open questions ' + safe('; '.join(assessment['missing_evidence'])))
        lines.append('')
    body = '\n'.join(lines)
    if len(body.encode()) > 50_000:
        body = body.encode()[:50_000].decode(errors='ignore').rsplit('\n', 1)[0]
        body += '\n\nThe comment was shortened to fit GitHub’s size limit.'
    return body + '\n\nFull evidence and options are in the **sca-ai-review** workflow artifact.'


if __name__ == '__main__':
    if os.getenv('GITHUB_ACTIONS') != 'true':
        raise SystemExit('PR reporting runs in GitHub Actions.')
    report = json.loads(Path(sys.argv[1]).read_text())
    print(json.dumps({'body': render(report, sys.argv[2])}))
