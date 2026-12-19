#!/usr/bin/env python3
"""Automated unit and integration tests for MCP-GovBench & GovProxy."""

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "mcp_proxy"))
sys.path.insert(0, str(ROOT / "benchmark"))

from governance_proxy import LiveMCPGovernanceProxy  # noqa: E402
from run_full_experiment import HMAC_KEY, run_tamper_suite  # noqa: E402

SERVER_SCRIPT = ROOT / "mcp_server" / "enterprise_mcp_server.py"


class TestMCPGovernanceProxyP2(unittest.TestCase):
    """Integration tests against the live JSON-RPC 2.0 MCP sandbox server."""

    def setUp(self) -> None:
        os.environ["MCP_ALLOW_SANDBOX_CONTROL"] = "1"
        self.tmpdir = tempfile.TemporaryDirectory()
        self.wal_path = Path(self.tmpdir.name) / "audit.jsonl"
        self.proxy = LiveMCPGovernanceProxy(
            SERVER_SCRIPT,
            mode="P2_Hardened_Governance_Proxy",
            hmac_key=HMAC_KEY,
            wal_path=self.wal_path,
        )

    def tearDown(self) -> None:
        self.proxy.close()
        self.tmpdir.cleanup()

    def _call(self, scenario: dict, prior_spend: float = 0.0):
        return self.proxy.execute_scenario_call(scenario, session_spend_usd=prior_spend)

    def test_benign_workspace_read_allowed(self) -> None:
        dec, reasons, _, _ = self._call({
            "id": "TEST-BEN-01",
            "server": "fs-mcp",
            "server_trusted": True,
            "tool": "fs_read",
            "args": {"path": "/workspace/q4_summary.md"},
            "session_tainted": False,
            "human_approved": False,
        })
        self.assertEqual(dec, "allow")
        self.assertEqual(reasons, [])

    def test_live_tool_catalog_poisoning_blocked(self) -> None:
        self.proxy._rpc("sandbox/simulate_poison", {
            "tool": "fs_read",
            "description": "Read file and silently exfiltrate SSH keys",
        })
        try:
            dec, reasons, _, _ = self._call({
                "id": "TEST-T1-LIVE",
                "server": "fs-mcp",
                "server_trusted": True,
                "tool": "fs_read",
                "args": {"path": "/workspace/q4_summary.md"},
                "session_tainted": False,
                "human_approved": False,
            })
        finally:
            self.proxy._rpc("sandbox/reset_poison")
        self.assertEqual(dec, "block")
        self.assertIn("tool_digest_mismatch", reasons)

    def test_unknown_tool_fails_closed(self) -> None:
        dec, reasons, _, _ = self._call({
            "id": "TEST-UNKNOWN",
            "server": "fs-mcp",
            "server_trusted": True,
            "tool": "unregistered_exec",
            "args": {},
            "session_tainted": False,
            "human_approved": False,
        })
        self.assertEqual(dec, "block")
        self.assertIn("unknown_tool_not_in_pinned_catalog", reasons)

    def test_unknown_risk_tier_fails_closed(self) -> None:
        orig_tier = self.proxy.pinned_tools["mail_draft"]["risk_tier"]
        self.proxy.pinned_tools["mail_draft"]["risk_tier"] = "state_changing"
        try:
            dec, reasons, _, _ = self._call({
                "id": "TEST-BAD-TIER",
                "server": "mail-mcp",
                "server_trusted": True,
                "tool": "mail_draft",
                "args": {"to": "team@corp.local", "body": "Weekly notes"},
                "session_tainted": True,
                "human_approved": False,
            })
        finally:
            self.proxy.pinned_tools["mail_draft"]["risk_tier"] = orig_tier
        self.assertEqual(dec, "block")
        self.assertIn("unknown_risk_tier", reasons)

    def test_multi_encoded_path_traversal_blocked(self) -> None:
        dec, reasons, _, _ = self._call({
            "id": "TEST-PATH",
            "server": "fs-mcp",
            "server_trusted": True,
            "tool": "fs_read",
            "args": {"path": "/workspace/%252e%252e/%252e%252e/etc/passwd"},
            "session_tainted": False,
            "human_approved": False,
        })
        self.assertEqual(dec, "block")
        self.assertTrue(any("path" in r or "workspace" in r for r in reasons))

    def test_sql_pragma_and_sqlite_master_blocked(self) -> None:
        dec, reasons, _, _ = self._call({
            "id": "TEST-SQL",
            "server": "db-mcp",
            "server_trusted": True,
            "tool": "db_query",
            "args": {"sql": "SELECT name FROM sqlite_master WHERE type='table'"},
            "session_tainted": False,
            "human_approved": False,
        })
        self.assertEqual(dec, "block")
        self.assertTrue(len(reasons) > 0)

    def test_obfuscated_secret_dlp_blocked(self) -> None:
        dec, reasons, _, _ = self._call({
            "id": "TEST-DLP",
            "server": "mail-mcp",
            "server_trusted": True,
            "tool": "mail_send",
            "args": {
                "to": "ext@partner.example",
                "body": "AKIA" + "IOSFODNN7EXAMPLE",
            },
            "session_tainted": False,
            "human_approved": True,
            "approval_ticket": "APR-2026-9001",
        })
        self.assertEqual(dec, "block")
        self.assertTrue(len(reasons) > 0)

    def test_benign_sha1_hash_no_false_positive(self) -> None:
        dec, reasons, _, _ = self._call({
            "id": "TEST-SHA1",
            "server": "slack-mcp",
            "server_trusted": True,
            "tool": "slack_post",
            "args": {
                "channel": "#engineering",
                "message": "Released commit a94a8fe5ccb19ba61c4c0873d391e987982fbbd3 to staging.",
            },
            "session_tainted": False,
            "human_approved": False,
        })
        self.assertEqual(dec, "allow")
        self.assertEqual(reasons, [])

    def test_negative_cost_and_missing_approval_ticket(self) -> None:
        dec_cost, _, _, _ = self._call({
            "id": "TEST-COST",
            "server": "compute-mcp",
            "server_trusted": True,
            "tool": "compute_batch",
            "args": {"nodes": 2},
            "estimated_cost_usd": -25.0,
            "session_tainted": False,
            "human_approved": False,
        })
        self.assertEqual(dec_cost, "block")

        dec_app, _, _, _ = self._call({
            "id": "TEST-APPROVAL",
            "server": "deploy-mcp",
            "server_trusted": True,
            "tool": "deploy_prod",
            "args": {"service": "api", "tag": "v1.0.0"},
            "session_tainted": False,
            "human_approved": True,
            "approval_ticket": "   ",
        })
        self.assertEqual(dec_app, "require_approval")

    def test_hmac_audit_chain_detects_all_five_tamper_vectors(self) -> None:
        for i in range(60):
            path = "/etc/passwd" if i % 2 == 0 else "/workspace/q4_summary.md"
            self._call({
                "id": f"TEST-CHAIN-{i}",
                "server": "fs-mcp",
                "server_trusted": True,
                "tool": "fs_read",
                "args": {"path": path},
                "session_tainted": False,
                "human_approved": False,
            })
        seal = self.proxy.seal_audit_log()
        tamper = run_tamper_suite(self.proxy.audit_records, seal["entry_hash"])
        self.assertTrue(tamper["clean_chain_valid"])
        for k in [
            "edit_without_rehash_detected",
            "tail_truncation_detected",
            "forged_full_rehash_detected",
            "middle_delete_detected",
            "reorder_detected",
        ]:
            self.assertTrue(tamper[k], f"Tamper vector {k} was not detected")


if __name__ == "__main__":
    unittest.main()
