"""Build and validate per-finding outcomes for alternative remediation."""

import json

FAILURE_REASONS = {
    'NO_FIXED_VERSION', 'INTRODUCES_VULNERABILITIES', 'RUNTIME_INCOMPATIBLE',
    'DEPENDENCY_CONFLICT', 'BUILD_FAILED', 'TEST_FAILED',
    'VULNERABILITY_PERSISTS', 'REVIEW_REJECTED',
}


def make_outcome(finding, commit, reason, triage=None, proposal=None,
                 changes=None, review=None, failures=None, graph=None):
    if reason not in FAILURE_REASONS:
        raise ValueError('Unsupported remediation failure reason')
    return {
        'finding': finding,
        'finding_id': finding.get('id') or finding.get('vulnerability_id'),
        'advisory': {'id': finding.get('id') or finding.get('vulnerability_id'),
                     'url': finding.get('url')},
        'package': finding.get('package'),
        'installed_versions': finding.get('versions') or [finding.get('installed_version')],
        'dependency_graph': graph or [],
        'triage': triage,
        'proposed_remediation': proposal,
        'attempted_changes': changes or [],
        'reviewer_feedback': review,
        'failures': failures or [],
        'failure_reason': reason,
        'commit': commit,
        'attempt_history': [],
    }


def can_retry(attempts, maximum):
    return 0 <= attempts < maximum


def eligible_for_pr(result):
    validation = result.get('validation', {})
    if result.get('status') == 'REMEDIATED':
        return validation.get('target_vulnerability_cleared') is True
    if result.get('status') == 'MITIGATED':
        required = ('security_regression_passed', 'functional_regression_passed',
                    'independent_review_approved')
        return (all(validation.get(key) is True for key in required)
                and bool(result.get('residual_risk'))
                and bool(result.get('mitigation_limitations')))
    return False


def write_json(path, value):
    with open(path, 'w', encoding='utf-8') as output:
        json.dump(value, output, indent=2, sort_keys=True)
        output.write('\n')
