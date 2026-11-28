# SPDX-License-Identifier: MIT
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from agents.tool_context import ToolContext

from ai_review import Assessment, Option, Strategy, investigate, selected_findings, validate


FINDING = {'finding_id': 'example', 'package': 'example', 'vulnerability_id': 'TEST-1',
           'severity': 'high', 'comparison': 'INTRODUCED', 'installed_version': '1.0.0',
           'fixed_versions': ['1.0.1'], 'ecosystem': 'npm', 'locations': []}


def assessment(evidence_id='manifest', version='1.0.1'):
    return Assessment(
        application_usage='UNKNOWN', deployment_context='UNKNOWN', context_evidence_ids=[evidence_id],
        missing_evidence=['Compatibility testing'],
        remediation_options=[Option(strategy=Strategy.UPGRADE, rationale='Scanner lists a fix',
                                    candidate_version=version, compatibility_checks=['Run tests'],
                                    evidence_ids=['grype', evidence_id])],
    )


class ReviewTests(unittest.IsolatedAsyncioTestCase):
    async def test_agent_tools_expose_only_requested_evidence(self):
        async def run(agent, payload, *, max_turns, run_config):
            self.assertEqual(json.loads(payload), FINDING)
            self.assertEqual(max_turns, 5)
            self.assertTrue(run_config.tracing_disabled)
            tool = next(tool for tool in agent.tools if tool.name == 'dependency_inventory')
            context = ToolContext(context=None, tool_name=tool.name, tool_call_id='test', tool_arguments='{}')
            result = await tool.on_invoke_tool(context, '{}')
            self.assertEqual(json.loads(result)['evidence_id'], 'manifest')
            return SimpleNamespace(final_output=assessment())

        with patch('ai_review.repository_evidence', return_value={'manifest': {'declarations': []}}), \
                patch('agents.Runner.run', side_effect=run):
            outcome = await investigate(FINDING, 'a' * 40, 'test-model')
        self.assertEqual(set(outcome['evidence']), {'grype', 'manifest'})

    def test_rejects_uncalled_evidence_and_unlisted_candidate_versions(self):
        with self.assertRaisesRegex(ValueError, 'unavailable evidence'):
            validate(assessment(), {'grype'}, FINDING['fixed_versions'])
        with self.assertRaisesRegex(ValueError, 'absent from Grype'):
            validate(assessment(version='9.9.9'), {'grype', 'manifest'}, FINDING['fixed_versions'])

    def test_selection_prioritizes_introduced_and_respects_target_filters(self):
        report = {'findings': [{**FINDING, 'finding_id': 'other', 'package': 'other',
                                'severity': 'critical', 'comparison': 'UNCHANGED'}, FINDING]}
        self.assertEqual(selected_findings(report, 'high', 1), [FINDING])
        self.assertEqual(selected_findings(report, 'high', 5, vulnerability='test-1',
                                           package='example'), [FINDING])
        self.assertEqual(selected_findings(report, 'critical', 5, package='example'), [])
