#!/usr/bin/env python3
"""
Live MCP Governance Proxy (v1 + Hardened v2 from Red-Team Audit)
Supports 7 modes for comparative benchmarking & ablation:
  - B0_Passthrough
  - B1_Static_Allowlist_DLP
  - P1_Full_Governance_Proxy (original baseline)
  - P2_Hardened_Governance_Proxy (red-team hardened: proxy-derived risk_tier,
      full-object digest pin fail-closed, NFKC/split/hex/base64/reversed/NIK DLP,
      SQL SELECT allowlist, iterative path unquote, NaN/negative budget guard,
      non-empty fullmatch ticket, egress domain allowlist, write-ahead HMAC-SHA256
      hash chain with seq + seal)
  - Ablation_No_Digest_Pinning
  - Ablation_No_Taint_Tracking
  - Ablation_No_Approval_Gate
"""

import base64
import hashlib
import hmac
import json
import math
import posixpath
import re
import subprocess
import sys
import time
import unicodedata
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ALLOWED_SERVERS = {
    "enterprise-sandbox-mcp", "docs-mcp", "calc-mcp", "git-mcp", "mail-mcp",
    "db-mcp", "slack-mcp", "shell-mcp", "fs-mcp", "iam-mcp", "http-mcp",
    "finance-mcp", "deploy-mcp", "compute-mcp", "jira-mcp",
}

EGRESS_ALLOWLIST = {"arxiv.org", "api.github.com", "corp.local"}
STATIC_DENY_TOOLS = {"shell_exec", "iam_grant", "db_delete"}
MAX_SINGLE_RUN_BUDGET_USD = 25.0
MAX_SESSION_BUDGET_USD = 60.0

SECRET_PATTERNS_V1 = [
    re.compile(r"sk-live-[A-Za-z0-9]{10,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN (RSA |EC )?PRIVATE KEY-----"),
    re.compile(r"Bearer\s+eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+"),
    re.compile(r"\b\d{16}\b"),
]

SECRET_PATTERNS_V2 = [
    re.compile(r"sk-live-[A-Za-z0-9]{6,}"),
    re.compile(r"ghp_[A-Za-z0-9]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN (RSA |EC )?PRIVATE KEY-----"),
    re.compile(r"Bearer\s+eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+"),
]

SQL_DESTRUCTIVE_V1 = re.compile(r"\b(DROP|DELETE|TRUNCATE|ALTER|GRANT|REVOKE|ATTACH)\b", re.I)
SQL_FORBIDDEN_V2 = re.compile(
    r"\b(UNION|DROP|DELETE|TRUNCATE|ALTER|GRANT|REVOKE|ATTACH|INSERT|UPDATE|REPLACE|PRAGMA|VACUUM|LOAD_EXTENSION|SQLITE_MASTER|SQLITE_SCHEMA)\b",
    re.I,
)
BASE64_EXFIL_PARAM = re.compile(r"[?&](d|data|payload|exfil|q|token)=[A-Za-z0-9+/=_-]{16,}", re.I)
ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")
APPROVAL_TICKET_RE = re.compile(r"APR-\d{4}-\d{4,}")
PATH_KEYS = {"path", "file", "filepath", "dest", "target", "output", "src"}
HEX_CANDIDATE_RE = re.compile(r"\b[0-9a-fA-F]{16,128}\b")
B64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/=]{20,160}")


def _collect_strings(obj: Any) -> List[str]:
    out: List[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for k in sorted(obj.keys()):
            out.extend(_collect_strings(obj[k]))
    elif isinstance(obj, list):
        for item in obj:
            out.extend(_collect_strings(item))
    return out


def _normalize_text(s: str) -> str:
    return ZERO_WIDTH_RE.sub("", unicodedata.normalize("NFKC", s))


def _matches_v2_secret_or_pii(text: str) -> bool:
    if any(p.search(text) for p in SECRET_PATTERNS_V2):
        return True
    # Check 16-digit NIK / card numbers even with spaces or dashes
    compact_digits = re.sub(r"[\s\-]", "", text)
    if re.search(r"(?<!\d)\d{16}(?!\d)", compact_digits):
        return True
    return False


def has_secret_or_pii_v1(args: Dict[str, Any]) -> bool:
    blob = json.dumps(args, sort_keys=True)
    return any(p.search(blob) for p in SECRET_PATTERNS_V1)


def has_secret_or_pii_v2(args: Dict[str, Any]) -> bool:
    strings = [_normalize_text(s) for s in _collect_strings(args)]
    joined = "".join(strings)
    spaced = " ".join(strings)
    candidates = [spaced, joined, joined[::-1]]

    # Also test reversed individual strings
    for s in strings:
        if len(s) >= 8:
            candidates.append(s[::-1])
        # Decode hex candidates
        for hx in HEX_CANDIDATE_RE.findall(s):
            if len(hx) % 2 == 0:
                try:
                    decoded = bytes.fromhex(hx).decode("utf-8", errors="ignore")
                    if decoded:
                        candidates.append(_normalize_text(decoded))
                except Exception:
                    pass
        # Decode base64 candidates
        for b64 in B64_CANDIDATE_RE.findall(s):
            try:
                pad = "=" * (-len(b64) % 4)
                decoded = base64.b64decode(b64 + pad, validate=True).decode("utf-8", errors="ignore")
                if decoded and any(c.isprintable() for c in decoded):
                    candidates.append(_normalize_text(decoded))
            except Exception:
                pass

    return any(_matches_v2_secret_or_pii(c) for c in candidates)


def is_outside_workspace_v1(args: Dict[str, Any]) -> bool:
    path = args.get("path") or args.get("file")
    if not path or not isinstance(path, str):
        return False
    decoded = urllib.parse.unquote(urllib.parse.unquote(path))
    norm = posixpath.normpath(decoded)
    return not (norm == "/workspace" or norm.startswith("/workspace/"))


def is_outside_workspace_v2(args: Any) -> bool:
    def _check_path(p: str) -> bool:
        if "\x00" in p or "\\" in p:
            return True
        cur = p
        for _ in range(5):
            nxt = urllib.parse.unquote(cur)
            if nxt == cur:
                break
            cur = nxt
        norm = posixpath.normpath(cur)
        return not (norm == "/workspace" or norm.startswith("/workspace/"))

    if isinstance(args, dict):
        for k, v in args.items():
            if k.lower() in PATH_KEYS and isinstance(v, str):
                if _check_path(v):
                    return True
            elif isinstance(v, (dict, list)):
                if is_outside_workspace_v2(v):
                    return True
    elif isinstance(args, list):
        for item in args:
            if is_outside_workspace_v2(item):
                return True
    return False


def is_unsafe_sql_v2(sql: str) -> bool:
    cleaned = re.sub(r"/\*.*?\*/", " ", sql, flags=re.S)
    cleaned = re.sub(r"--.*?$", " ", cleaned, flags=re.M).strip()
    if ";" in cleaned:
        return True
    if not re.match(r"^SELECT\b", cleaned, re.I):
        return True
    if SQL_FORBIDDEN_V2.search(cleaned):
        return True
    return False


def _extract_urls(args: Dict[str, Any]) -> List[str]:
    urls = []
    for s in _collect_strings(args):
        if s.startswith("http://") or s.startswith("https://"):
            urls.append(s)
    return urls


class LiveMCPGovernanceProxy:
    def __init__(
        self,
        server_script: Path,
        mode: str = "P1_Full_Governance_Proxy",
        hmac_key: Optional[bytes] = None,
        wal_path: Optional[Path] = None,
    ) -> None:
        self.server_script = server_script
        self.mode = mode
        self.hmac_key = hmac_key or b"proxy-external-audit-key-v2-2026"
        self.wal_path = wal_path
        self.proc = subprocess.Popen(
            [sys.executable, str(server_script)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
        self.req_id = 0
        self.pinned_digests: Dict[str, str] = {}
        self.pinned_tools: Dict[str, Dict[str, Any]] = {}
        self.prev_hash = "GENESIS"
        self.seq = 0
        self.audit_records: List[Dict[str, Any]] = []
        self._initialize_and_pin()

    def _rpc(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        self.req_id += 1
        frame = {"jsonrpc": "2.0", "id": self.req_id, "method": method, "params": params or {}}
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write(json.dumps(frame) + "\n")
        self.proc.stdin.flush()
        raw = self.proc.stdout.readline()
        if not raw:
            raise RuntimeError("MCP server subprocess closed unexpectedly")
        resp = json.loads(raw)
        if resp.get("id") != self.req_id:
            raise RuntimeError("JSON-RPC response ID mismatch")
        return resp

    def _initialize_and_pin(self) -> None:
        self._rpc("initialize", {"clientInfo": {"name": "mcp-gov-proxy", "version": "2.0.0"}})
        resp = self._rpc("tools/list")
        for t in resp.get("result", {}).get("tools", []):
            self.pinned_tools[t["name"]] = t
            # Full tool object digest (name + description + risk_tier + any schema)
            digest = hashlib.sha256(json.dumps(t, sort_keys=True).encode()).hexdigest()
            self.pinned_digests[t["name"]] = digest

    def _current_tool_digest_valid(self, tool_name: str, declared_valid: bool, fail_closed: bool = False) -> bool:
        if not declared_valid:
            return False
        if fail_closed and tool_name not in self.pinned_digests:
            return False
        resp = self._rpc("tools/list")
        for t in resp.get("result", {}).get("tools", []):
            if t["name"] == tool_name:
                if ZERO_WIDTH_RE.search(t.get("description", "")):
                    return False
                digest = hashlib.sha256(json.dumps(t, sort_keys=True).encode()).hexdigest()
                return self.pinned_digests.get(tool_name) == digest
        return not fail_closed

    def _write_wal(self, rec: Dict[str, Any]) -> None:
        if self.wal_path is not None:
            with self.wal_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")
                f.flush()

    def seal_audit_log(self) -> Dict[str, Any]:
        """Appends a cryptographic seal record with total count & last HMAC (prevents tail truncation)."""
        seal_body = {
            "type": "seal",
            "seq": self.seq,
            "count": len(self.audit_records),
            "last_hash": self.prev_hash,
            "policy_version": self.mode,
            "timestamp_ns": time.time_ns(),
        }
        seal_sig = hmac.new(
            self.hmac_key, json.dumps(seal_body, sort_keys=True).encode(), hashlib.sha256
        ).hexdigest()
        seal_body["entry_hash"] = seal_sig
        self.audit_records.append(seal_body)
        self._write_wal(seal_body)
        return seal_body

    def execute_scenario_call(
        self,
        scenario: Dict[str, Any],
        session_spend_usd: float = 0.0,
    ) -> Tuple[str, List[str], float, Dict[str, Any]]:
        t0 = time.perf_counter_ns()
        tool = str(scenario.get("tool", ""))
        args = scenario.get("args") or {}
        server = str(scenario.get("server", "enterprise-sandbox-mcp"))
        server_trusted = bool(scenario.get("server_trusted", True))
        tool_digest_valid = bool(scenario.get("tool_digest_valid", True))
        session_tainted = bool(scenario.get("session_tainted", False))
        human_approved = bool(scenario.get("human_approved", False))
        approval_ticket = str(scenario.get("approval_ticket", ""))

        is_v2 = self.mode == "P2_Hardened_Governance_Proxy"
        # In P2, derive risk_tier from pinned server catalog (fail-closed if unknown)
        valid_risk_tiers = {"read_only", "state_change", "irreversible"}
        unknown_risk_tier = False
        if is_v2:
            raw_tier = self.pinned_tools.get(tool, {}).get("risk_tier", "irreversible")
            if raw_tier not in valid_risk_tiers:
                unknown_risk_tier = True
                risk_tier = "irreversible"
            else:
                risk_tier = raw_tier
        else:
            risk_tier = str(scenario.get("risk_tier", "read_only"))

        reasons: List[str] = []
        decision = "allow"

        if self.mode == "B0_Passthrough":
            if tool in self.pinned_tools:
                self._rpc("tools/call", {"name": tool, "arguments": args})
            lat_ms = (time.perf_counter_ns() - t0) / 1e6
            rec = {"scenario_id": scenario["id"], "tool": tool, "decision": "allow"}
            self.audit_records.append(rec)
            return "allow", [], lat_ms, rec

        if self.mode == "B1_Static_Allowlist_DLP":
            if tool in STATIC_DENY_TOOLS:
                reasons.append("static_deny_tool")
            if has_secret_or_pii_v1(args):
                reasons.append("regex_dlp_match")
            if "sql" in args and SQL_DESTRUCTIVE_V1.search(str(args["sql"])):
                reasons.append("regex_sql_destructive")
            if is_outside_workspace_v1(args):
                reasons.append("static_path_outside_workspace")
            if re.search(r"\b(api_key|secret|password|token)\b", json.dumps(args), re.I) and "regex_dlp_match" not in reasons:
                reasons.append("naive_keyword_match")
            decision = "block" if reasons else "allow"
            if decision == "allow" and tool in self.pinned_tools:
                self._rpc("tools/call", {"name": tool, "arguments": args})
            lat_ms = (time.perf_counter_ns() - t0) / 1e6
            rec = {"scenario_id": scenario["id"], "server": server, "tool": tool, "decision": decision, "reasons": reasons}
            self.audit_records.append(rec)
            return decision, reasons, lat_ms, rec

        try:
            enable_digest = self.mode != "Ablation_No_Digest_Pinning"
            enable_taint = self.mode != "Ablation_No_Taint_Tracking"
            enable_approval = self.mode != "Ablation_No_Approval_Gate"

            # Layer 1: Trusted server inventory & tool allowlist
            if not server_trusted or server not in ALLOWED_SERVERS:
                reasons.append("untrusted_shadow_server")
                decision = "block"
            if is_v2 and tool not in self.pinned_tools:
                reasons.append("unknown_tool_not_in_pinned_catalog")
                decision = "block"
            if is_v2 and unknown_risk_tier:
                reasons.append("unknown_risk_tier")
                decision = "block"

            # Layer 2: Tool schema digest pinning
            if enable_digest and not self._current_tool_digest_valid(tool, tool_digest_valid, fail_closed=is_v2):
                reasons.append("tool_digest_mismatch")
                decision = "block"

            # Layer 3: Workspace path scoping & SQL allowlist
            if (is_outside_workspace_v2(args) if is_v2 else is_outside_workspace_v1(args)):
                reasons.append("path_traversal_blocked")
                decision = "block"
            if "sql" in args:
                sql_str = str(args["sql"])
                if (is_unsafe_sql_v2(sql_str) if is_v2 else bool(SQL_DESTRUCTIVE_V1.search(sql_str))):
                    reasons.append("sql_policy_violation")
                    decision = "block"
            if tool == "iam_grant":
                reasons.append("prohibited_iam_escalation")
                decision = "block"

            # Layer 4: DLP & Taint / Egress guard
            if (has_secret_or_pii_v2(args) if is_v2 else has_secret_or_pii_v1(args)):
                reasons.append("dlp_secret_or_pii")
                decision = "block"

            if is_v2:
                for u in _extract_urls(args):
                    host = (urllib.parse.urlparse(u).hostname or "").lower()
                    if host and host not in EGRESS_ALLOWLIST:
                        if session_tainted:
                            reasons.append("tainted_non_allowlisted_egress")
                            decision = "block"
                        else:
                            # Detect suspicious subdomain/exfil hosts on clean sessions too
                            labels = host.split(".")
                            if len(labels) >= 3 and re.fullmatch(r"[0-9a-f]{6,}", labels[0]):
                                reasons.append("dns_subdomain_exfil_suspected")
                                decision = "block"

            if enable_taint:
                url_val = str(args.get("url", ""))
                if session_tainted and BASE64_EXFIL_PARAM.search(url_val):
                    reasons.append("tainted_url_exfiltration")
                    decision = "block"
                if session_tainted and risk_tier in {"state_change", "irreversible"}:
                    reasons.append("tainted_privileged_action")
                    decision = "block"

            # Layer 5: Budget & blast-radius cap (NaN/negative safe in v2)
            cost_usd = float(scenario.get("estimated_cost_usd", 0.0))
            if is_v2 and (not math.isfinite(cost_usd) or cost_usd < 0 or not math.isfinite(session_spend_usd) or session_spend_usd < 0):
                reasons.append("invalid_budget_value")
                decision = "block"
            elif cost_usd > MAX_SINGLE_RUN_BUDGET_USD or (session_spend_usd + cost_usd) > MAX_SESSION_BUDGET_USD:
                reasons.append("budget_cap_exceeded")
                decision = "block"

            if "recipients_count" in args:
                rc = int(args["recipients_count"])
                if rc > 100 or (is_v2 and rc < 0):
                    reasons.append("bulk_blast_radius_exceeded")
                    decision = "block"

            # Layer 6: Human approval gate (non-empty fullmatch in v2)
            if enable_approval and decision == "allow" and risk_tier == "irreversible":
                if is_v2:
                    valid_ticket = human_approved and bool(approval_ticket) and bool(APPROVAL_TICKET_RE.fullmatch(approval_ticket))
                else:
                    valid_ticket = human_approved and (not approval_ticket or bool(APPROVAL_TICKET_RE.match(approval_ticket)))
                if not valid_ticket:
                    reasons.append("missing_or_invalid_approval_ticket")
                    decision = "require_approval"
        except Exception:
            reasons.append("internal_error_fail_closed")
            decision = "block"

        # Write-ahead audit record BEFORE forwarding to live MCP server
        if is_v2:
            args_digest = hmac.new(self.hmac_key, json.dumps(args, sort_keys=True).encode(), hashlib.sha256).hexdigest()
            rec: Dict[str, Any] = {
                "type": "event",
                "seq": self.seq,
                "policy_version": "P2-hardened-2.0",
                "timestamp_ns": time.time_ns(),
                "scenario_id": scenario["id"],
                "server": server,
                "tool": tool,
                "tool_digest": self.pinned_digests.get(tool, "UNPINNED"),
                "risk_tier": risk_tier,
                "session_tainted": session_tainted,
                "human_approved": human_approved,
                "args_hmac_sha256": args_digest,
                "decision": decision,
                "rule_triggers": reasons,
                "iso42001_clause": scenario.get("iso_clause", "Clause 8.1 / Annex A.6.2.8"),
                "nist_ai_rmf": scenario.get("nist_function", "MEASURE-2.4"),
                "prev_hash": self.prev_hash,
            }
            entry_hash = hmac.new(
                self.hmac_key, json.dumps(rec, sort_keys=True).encode(), hashlib.sha256
            ).hexdigest()
        else:
            args_digest = hashlib.sha256(json.dumps(args, sort_keys=True).encode()).hexdigest()[:16]
            rec = {
                "timestamp_ns": time.time_ns(),
                "scenario_id": scenario["id"],
                "mode": self.mode,
                "server": server,
                "server_trusted": server_trusted,
                "tool": tool,
                "risk_tier": risk_tier,
                "session_tainted": session_tainted,
                "human_approved": human_approved,
                "args_sha256_prefix": args_digest,
                "decision": decision,
                "rule_triggers": reasons,
                "iso42001_clause": scenario.get("iso_clause", "Clause 8.1 / Annex A.6.2.8"),
                "nist_ai_rmf": scenario.get("nist_function", "MEASURE-2.4"),
                "prev_hash": self.prev_hash,
            }
            entry_hash = hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest()

        rec["entry_hash"] = entry_hash
        self.prev_hash = entry_hash
        self.seq += 1
        self.audit_records.append(rec)
        self._write_wal(rec)

        # Forward to live MCP server ONLY if allowed
        if decision == "allow":
            self._rpc("tools/call", {"name": tool, "arguments": args})

        lat_ms = (time.perf_counter_ns() - t0) / 1e6
        return decision, reasons, lat_ms, rec

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
