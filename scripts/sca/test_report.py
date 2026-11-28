# SPDX-License-Identifier: MIT
import copy
import json
from pathlib import Path
import os
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from report import normalize, reconcile, scan_identity


def match(version='1.0.0', path='/node_modules/example/package.json', fixed='1.1.0'):
    return {
        'vulnerability': {'id': 'CVE-2099-0001', 'namespace': 'example', 'severity': 'High',
                          'fix': {'versions': [fixed]}},
        'artifact': {'name': 'example', 'type': 'npm', 'version': version,
                     'purl': f'pkg:npm/%40scope/example@{version}',
                     'locations': [{'path': path, 'layerID': 'sha256:first'}]},
    }


def report(*matches):
    return {
        'matches': list(matches),
        'source': {'type': 'image', 'target': {'os': 'linux', 'architecture': 'amd64'}},
        'descriptor': {'version': 'test', 'db': {'status': {
            'built': '2099-01-01T00:00:00Z', 'from': 'test-db', 'schemaVersion': '6.0.0',
        }}},
    }


class ReportTests(unittest.TestCase):
    def test_deduplicates_matches_and_preserves_context(self):
        first = match()
        second = copy.deepcopy(first)
        second['artifact']['locations'][0]['layerID'] = 'sha256:second'
        third = match(path='/nested/node_modules/example/package.json')
        rows = normalize(report(first, first, second, third))
        self.assertEqual(sorted(len(row['observations']) for row in rows), [1, 2])
        self.assertEqual(rows, normalize(report(third, second, first)))
        self.assertEqual(rows[0]['package_identity'], 'pkg:npm/%40scope/example')

    def test_classifies_version_and_advisory_changes(self):
        previous = normalize(report(match(), match(path='/removed')))
        current = normalize(report(match('1.0.1'), match(path='/added')))
        rows = reconcile(current, previous)
        self.assertEqual(sorted(row['comparison'] for row in rows),
                         ['CHANGED', 'INTRODUCED', 'NO_LONGER_OBSERVED', 'NO_LONGER_OBSERVED'])
        self.assertEqual(reconcile(normalize(report(match())), previous)[0]['comparison'], 'UNCHANGED')
        revised = normalize(report(match(fixed='1.2.0')))
        self.assertEqual(reconcile(revised, previous)[0]['comparison'], 'CHANGED')

    def test_rejects_missing_or_divergent_scan_metadata(self):
        valid = report()
        self.assertIsNotNone(scan_identity(valid))
        self.assertIsNone(scan_identity({'matches': []}))
        other = copy.deepcopy(valid)
        other['descriptor']['db']['status']['built'] = '2099-01-02T00:00:00Z'
        self.assertNotEqual(scan_identity(other), scan_identity(valid))
        other['descriptor']['db']['status']['valid'] = False
        self.assertIsNone(scan_identity(other))
        with self.assertRaises(ValueError):
            normalize({'matches': None})

    def test_ignores_output_file_but_compares_matching_settings(self):
        proposed, base = report(), report()
        proposed['descriptor']['configuration'] = {'file': 'head.json', 'only-fixed': False}
        base['descriptor']['configuration'] = {'file': 'base.json', 'only-fixed': False}
        self.assertEqual(scan_identity(proposed), scan_identity(base))
        base['descriptor']['configuration']['only-fixed'] = True
        self.assertNotEqual(scan_identity(proposed), scan_identity(base))

    def test_cli_does_not_attribute_findings_to_pr_without_comparable_base(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp)
            head_file, base_file = path / 'head.json', path / 'base.json'
            output, summary = path / 'output.json', path / 'summary.md'
            head_file.write_text(json.dumps(report(match())))
            base_file.write_text(json.dumps({'matches': []}))
            subprocess.run([
                sys.executable, str(Path(__file__).with_name('report.py')), str(head_file),
                '--base', str(base_file), '--base-commit', 'base', '--commit', 'head',
                '--target', 'test-image', '--output', str(output), '--summary', str(summary),
            ], check=True, env={**os.environ, 'GITHUB_ACTIONS': 'true'})
            result = json.loads(output.read_text())
            self.assertEqual(result['findings'][0]['comparison'], 'UNKNOWN')
            self.assertIn('Could not verify matching', summary.read_text())
