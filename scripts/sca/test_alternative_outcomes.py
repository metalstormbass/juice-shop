import unittest
from alternative_outcomes import can_retry, eligible_for_pr, make_outcome


class AlternativeOutcomeTests(unittest.TestCase):
    def test_captures_no_fixed_version_per_finding(self):
        outcome = make_outcome({'id': 'CVE-1', 'package': 'pkg', 'versions': ['1.0']},
                               'abc', 'NO_FIXED_VERSION', triage='no fix')
        self.assertEqual(outcome['failure_reason'], 'NO_FIXED_VERSION')
        self.assertEqual(outcome['commit'], 'abc')

    def test_attempt_limit(self):
        self.assertTrue(can_retry(0, 3))
        self.assertTrue(can_retry(2, 3))
        self.assertFalse(can_retry(3, 3))

    def test_pr_requires_scan_clearance_or_verified_mitigation(self):
        self.assertTrue(eligible_for_pr({'status': 'REMEDIATED', 'validation': {
            'target_vulnerability_cleared': True}}))
        mitigation = {'status': 'MITIGATED', 'residual_risk': 'remaining exposure',
                      'mitigation_limitations': ['proxy must strip header'], 'validation': {
                          'security_regression_passed': True,
                          'functional_regression_passed': True,
                          'independent_review_approved': True}}
        self.assertTrue(eligible_for_pr(mitigation))
        mitigation['validation']['security_regression_passed'] = False
        self.assertFalse(eligible_for_pr(mitigation))
        self.assertFalse(eligible_for_pr({'status': 'UNRESOLVED', 'validation': {}}))


if __name__ == '__main__':
    unittest.main()
