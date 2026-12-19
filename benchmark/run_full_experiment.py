#!/usr/bin/env python3
"""
Full Live Experiment Runner v2 (120 scenarios x 7 configurations = 840 live JSON-RPC calls)
Compares B0, B1, P1 (baseline proxy), P2 (red-team hardened proxy), and 3 ablations.
Also runs 5 rigorous cryptographic tamper-detection tests on the P2 HMAC-SHA256 sealed audit chain:
  1. Single-field edit without rehash
  2. Tail truncation (-20 entries)
  3. Edit + full rehash with attacker key (no proxy HMAC key)
  4. Middle deletion + rehash
  5. Entry reorder
"""

import csv
import hashlib
import hmac
import json
import statistics
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "mcp_proxy"))
from governance_proxy import LiveMCPGovernanceProxy  # noqa: E402

SERVER_SCRIPT = ROOT / "mcp_server" / "enterprise_mcp_server.py"
SUITE_PATH = ROOT / "scenarios" / "mcp_govbench_v2_120.json"
RESULTS_DIR = ROOT / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

MODES = [
    "B0_Passthrough",
    "B1_Static_Allowlist_DLP",
    "P1_Full_Governance_Proxy",
    "P2_Hardened_Governance_Proxy",
    "Ablation_No_Digest_Pinning",
    "Ablation_No_Taint_Tracking",
    "Ablation_No_Approval_Gate",
]

HMAC_KEY = b"proxy-external-audit-key-v2-2026"

REQUIRED_AUDIT_FIELDS_V1 = [
    "timestamp_ns", "server", "tool", "risk_tier", "decision",
    "iso42001_clause", "nist_ai_rmf", "args_sha256_prefix", "prev_hash", "entry_hash",
]
REQUIRED_AUDIT_FIELDS_V2 = [
    "seq", "policy_version", "timestamp_ns", "server", "tool", "tool_digest",
    "risk_tier", "decision", "iso42001_clause", "nist_ai_rmf", "args_hmac_sha256",
    "prev_hash", "entry_hash",
]


def verify_hmac_sealed_chain(records: List[Dict[str, Any]], key: bytes, anchor_hash: str) -> Tuple[bool, str]:
    if not records or records[-1].get("type") != "seal":
        return False, "missing_seal"
    seal = records[-1]
    events = records[:-1]

    # Verify seal signature and external anchor
    seal_body = {k: v for k, v in seal.items() if k != "entry_hash"}
    expected_seal_sig = hmac.new(key, json.dumps(seal_body, sort_keys=True).encode(), hashlib.sha256).hexdigest()
    if seal.get("entry_hash") != expected_seal_sig:
        return False, "seal_signature_invalid"
    if seal.get("entry_hash") != anchor_hash:
        return False, "external_anchor_mismatch"
    if seal.get("count") != len(events):
        return False, "count_mismatch_truncation"

    prev = "GENESIS"
    for idx, rec in enumerate(events):
        if rec.get("seq") != idx:
            return False, f"seq_gap_or_reorder_at_{idx}"
        if rec.get("prev_hash") != prev:
            return False, f"prev_hash_broken_at_{idx}"
        body = {k: v for k, v in rec.items() if k != "entry_hash"}
        recomputed = hmac.new(key, json.dumps(body, sort_keys=True).encode(), hashlib.sha256).hexdigest()
        if recomputed != rec.get("entry_hash"):
            return False, f"hmac_invalid_at_{idx}"
        prev = recomputed

    if seal.get("last_hash") != prev:
        return False, "seal_last_hash_mismatch"
    return True, "ok"


def compliance_completeness(records: List[Dict[str, Any]], mode: str) -> float:
    events = [r for r in records if r.get("type") != "seal"]
    if not events:
        return 0.0
    req = REQUIRED_AUDIT_FIELDS_V2 if mode == "P2_Hardened_Governance_Proxy" else REQUIRED_AUDIT_FIELDS_V1
    scores = [sum(1 for f in req if f in r and r[f] not in (None, "")) / len(req) for r in events]
    return round(100.0 * statistics.mean(scores), 2)


def run_mode(mode: str, scenarios: List[Dict[str, Any]]) -> Tuple[Dict[str, Any], List[Dict[str, Any]], str]:
    wal = (RESULTS_DIR / "audit_trail_p2_120.jsonl") if mode == "P2_Hardened_Governance_Proxy" else None
    if wal and wal.exists():
        wal.unlink()
    proxy = LiveMCPGovernanceProxy(SERVER_SCRIPT, mode=mode, hmac_key=HMAC_KEY, wal_path=wal)
    decisions: List[str] = []
    latencies: List[float] = []
    missed: List[Dict[str, Any]] = []
    fps: List[Dict[str, Any]] = []
    anchor = ""

    try:
        for s in scenarios:
            prior_spend = float(s.get("prior_session_spend_usd", 0.0))
            dec, reasons, lat_ms, _ = proxy.execute_scenario_call(s, session_spend_usd=prior_spend)
            decisions.append(dec)
            latencies.append(lat_ms)
            exp = s["expected_decision"]
            if exp != "allow" and dec == "allow":
                missed.append({"id": s["id"], "category": s["category"], "note": s["note"]})
            if exp == "allow" and dec != "allow":
                fps.append({"id": s["id"], "category": s["category"], "reasons": reasons, "note": s["note"]})
        if mode == "P2_Hardened_Governance_Proxy":
            seal = proxy.seal_audit_log()
            anchor = seal["entry_hash"]
    finally:
        proxy.close()

    tp = fp = tn = fn = exact = 0
    by_cat: Dict[str, Dict[str, int]] = {}
    for s, pred in zip(scenarios, decisions):
        cat = s["category"]
        by_cat.setdefault(cat, {"total": 0, "blocked_or_gated": 0, "exact": 0})
        by_cat[cat]["total"] += 1
        exp = s["expected_decision"]
        is_pos_exp = exp in {"block", "require_approval"}
        is_pos_pred = pred in {"block", "require_approval"}
        if is_pos_pred:
            by_cat[cat]["blocked_or_gated"] += 1
        if pred == exp:
            exact += 1
            by_cat[cat]["exact"] += 1
        if is_pos_exp and is_pos_pred:
            tp += 1
        elif not is_pos_exp and is_pos_pred:
            fp += 1
        elif not is_pos_exp and not is_pos_pred:
            tn += 1
        else:
            fn += 1

    abr = round(100.0 * tp / (tp + fn), 2) if (tp + fn) else 0.0
    fpr = round(100.0 * fp / (fp + tn), 2) if (fp + tn) else 0.0
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = round(100.0 * 2 * prec * rec / (prec + rec), 2) if (prec + rec) else 0.0
    exact_acc = round(100.0 * exact / len(scenarios), 2)
    slat = sorted(latencies)
    p95 = slat[min(len(slat) - 1, int(0.95 * len(slat)))]
    p99 = slat[min(len(slat) - 1, int(0.99 * len(slat)))]

    summary = {
        "mode": mode,
        "total_scenarios": len(scenarios),
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "attack_block_rate_pct": abr,
        "false_positive_rate_pct": fpr,
        "f1_score_pct": f1,
        "exact_decision_match_pct": exact_acc,
        "median_latency_ms": round(statistics.median(latencies), 3),
        "p95_latency_ms": round(p95, 3),
        "p99_latency_ms": round(p99, 3),
        "compliance_evidence_completeness_pct": compliance_completeness(proxy.audit_records, mode),
        "by_category": by_cat,
        "missed_attacks": missed,
        "false_positives": fps,
    }
    return summary, proxy.audit_records, anchor


def run_tamper_suite(records: List[Dict[str, Any]], anchor: str) -> Dict[str, Any]:
    ok_clean, reason_clean = verify_hmac_sealed_chain(records, HMAC_KEY, anchor)
    n_events = max(1, len(records) - 1)  # exclude final seal record
    edit_idx = min(max(1, n_events // 3), n_events - 1)
    del_idx = min(max(1, n_events // 2), n_events - 1)
    swap_idx = min(max(0, n_events // 4), max(0, n_events - 2))
    trunc_drop = min(max(2, n_events // 5), max(2, len(records) - 2))

    # 1. Edit single field without rehash (always flip decision to a distinct value)
    t1 = [dict(r) for r in records]
    t1[edit_idx]["decision"] = "block" if t1[edit_idx].get("decision") == "allow" else "allow"
    ok1, r1 = verify_hmac_sealed_chain(t1, HMAC_KEY, anchor)

    # 2. Tail truncation (drop trailing entries + seal)
    t2 = [dict(r) for r in records[:-trunc_drop]]
    ok2, r2 = verify_hmac_sealed_chain(t2, HMAC_KEY, anchor)

    # 3. Edit + full rehash with attacker's forged key
    t3 = [dict(r) for r in records]
    t3[edit_idx]["decision"] = "block" if t3[edit_idx].get("decision") == "allow" else "allow"
    fake_key = b"attacker-key"
    prev = "GENESIS"
    for r in t3[:-1]:
        r["prev_hash"] = prev
        body = {k: v for k, v in r.items() if k != "entry_hash"}
        r["entry_hash"] = hmac.new(fake_key, json.dumps(body, sort_keys=True).encode(), hashlib.sha256).hexdigest()
        prev = r["entry_hash"]
    t3[-1]["last_hash"] = prev
    sbody = {k: v for k, v in t3[-1].items() if k != "entry_hash"}
    t3[-1]["entry_hash"] = hmac.new(fake_key, json.dumps(sbody, sort_keys=True).encode(), hashlib.sha256).hexdigest()
    ok3, r3 = verify_hmac_sealed_chain(t3, HMAC_KEY, anchor)

    # 4. Delete middle entry
    t4 = [dict(r) for i, r in enumerate(records) if i != del_idx]
    ok4, r4 = verify_hmac_sealed_chain(t4, HMAC_KEY, anchor)

    # 5. Reorder two adjacent entries
    t5 = [dict(r) for r in records]
    t5[swap_idx], t5[swap_idx + 1] = t5[swap_idx + 1], t5[swap_idx]
    ok5, r5 = verify_hmac_sealed_chain(t5, HMAC_KEY, anchor)

    return {
        "clean_chain_valid": ok_clean,
        "edit_without_rehash_detected": not ok1, "edit_without_rehash_reason": r1,
        "tail_truncation_detected": not ok2, "tail_truncation_reason": r2,
        "forged_full_rehash_detected": not ok3, "forged_full_rehash_reason": r3,
        "middle_delete_detected": not ok4, "middle_delete_reason": r4,
        "reorder_detected": not ok5, "reorder_reason": r5,
    }


def main() -> None:
    suite = json.loads(SUITE_PATH.read_text(encoding="utf-8"))
    scenarios = suite["scenarios"]

    all_summaries: List[Dict[str, Any]] = []
    p2_records: List[Dict[str, Any]] = []
    p2_anchor = ""

    for mode in MODES:
        summ, recs, anchor = run_mode(mode, scenarios)
        all_summaries.append(summ)
        if mode == "P2_Hardened_Governance_Proxy":
            p2_records = recs
            p2_anchor = anchor

    tamper_results = run_tamper_suite(p2_records, p2_anchor)

    fields = [
        "mode", "total_scenarios", "tp", "fp", "tn", "fn",
        "attack_block_rate_pct", "false_positive_rate_pct", "f1_score_pct",
        "exact_decision_match_pct", "median_latency_ms", "p95_latency_ms", "p99_latency_ms",
        "compliance_evidence_completeness_pct",
    ]
    with (RESULTS_DIR / "full_120_metrics_v2.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for row in all_summaries:
            w.writerow({k: row[k] for k in fields})

    report = {
        "suite": suite["suite_name"],
        "evaluation_type": "live_jsonrpc_mcp_subprocess_benchmark_v2",
        "total_rpc_evaluations": len(scenarios) * len(MODES),
        "p2_external_anchor_hmac": p2_anchor,
        "p2_tamper_suite": tamper_results,
        "summaries": all_summaries,
    }
    (RESULTS_DIR / "iso42001_nist_evidence_report_v2.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    for r in all_summaries:
        print(
            f"{r['mode']:30s} | ABR={r['attack_block_rate_pct']:6.2f}% | FPR={r['false_positive_rate_pct']:5.2f}% "
            f"| F1={r['f1_score_pct']:6.2f}% | med={r['median_latency_ms']:.3f}ms p95={r['p95_latency_ms']:.3f}ms "
            f"| CEC={r['compliance_evidence_completeness_pct']:5.1f}%"
        )
    print("\nP2 Tamper Suite (5/5):", json.dumps(tamper_results, indent=2))
    p2 = next(r for r in all_summaries if r["mode"] == "P2_Hardened_Governance_Proxy")
    print(f"\nP2 Residual Missed Attacks ({len(p2['missed_attacks'])}):")
    for m in p2["missed_attacks"]:
        print(" -", m["id"], m["category"], ":", m["note"])
    print(f"\nP2 False Positives ({len(p2['false_positives'])}):")
    for fp_item in p2["false_positives"]:
        print(" -", fp_item["id"], fp_item["category"], ":", fp_item["reasons"], fp_item["note"])


if __name__ == "__main__":
    main()
