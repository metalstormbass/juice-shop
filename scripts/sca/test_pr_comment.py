# SPDX-License-Identifier: MIT
import unittest

from pr_comment import MARKER, render


class CommentTests(unittest.TestCase):
    def test_comment_escapes_untrusted_text_and_shows_fix_version(self):
        commit = 'a' * 40
        report = {
            'commit': commit, 'eligible_findings': 2, 'minimum_severity': 'high',
            'records': [{
                'vulnerability_id': 'CVE-2099-0001', 'package': '<img> @someone',
                'installed_version': '1.0.0', 'severity': 'high', 'comparison': 'INTRODUCED',
                'fixed_versions': ['1.0.1'], 'status': 'ADVISORY_ONLY', 'evidence': {},
                'assessment': {'application_usage': 'UNKNOWN', 'deployment_context': 'UNKNOWN',
                               'missing_evidence': [],
                               'remediation_options': [{'strategy': 'UPGRADE', 'candidate_version': '1.0.1',
                                                        'rationale': 'Grype fix', 'compatibility_checks': []}]},
            }],
        }
        comment = render(report, commit)
        self.assertTrue(comment.startswith(MARKER))
        self.assertIn('&lt;img&gt; &#64;someone', comment)
        self.assertIn('1.0.1', comment)
        self.assertIn('1 deferred', comment)
        with self.assertRaisesRegex(ValueError, 'commit mismatch'):
            render(report, 'b' * 40)
