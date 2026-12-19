#!/usr/bin/env python3
"""
Verified v3 Experiment Runner:
  - Enables MCP_ALLOW_SANDBOX_CONTROL=1 so T1 scenarios perform REAL live tool catalog
    poisoning via sandbox/simulate_poison (and reset via sandbox/reset_poison)
  - Runs all 7 configurations on:
      (1) Deduplicated 120-scenario Dev Suite (840 scenario evaluations)
      (2) Unseen 40-scenario Held-Out Generalization Suite (280 scenario evaluations)
  - Verifies 5/5 HMAC-SHA256 tamper-detection suite on Dev P2 audit trail
"""

import csv
import json
import os
import statistics
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "mcp_proxy"))
sys.path.insert(0, str(ROOT / "benchmark"))

from governance_proxy import LiveMCPGovernanceProxy  # noqa: E402
from run_full_experiment import HMAC_KEY, compliance_completeness, run_tamper_suite  # noqa: E402

SERVER_SCRIPT = ROOT / "mcp_server" / "enterprise_mcp_server.py"
DEV_SUITE = ROOT / "scenarios" / "mcp_govbench_v3_dev120.json"
HELDOUT_SUITE = ROOT / "scenarios" / "mcp_govbench_v3_heldout40.json"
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


def eval_suite(suite_path: Path, tag: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    os.environ["MCP_ALLOW_SANDBOX_CONTROL"] = "1"
    suite = json.loads(suite_path.read_text(encoding="utf-8"))
    scenarios = suite["scenarios"]

    summaries: List[Dict[str, Any]] = []
    tamper_res: Dict[str, Any] = {}

    for mode in MODES:
        wal = (RESULTS_DIR / f"audit_trail_p2_{tag}.jsonl") if mode == "P2_Hardened_Governance_Proxy" else None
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
                did_poison = False
                if s.get("simulate_live_poison"):
                    proxy._rpc("sandbox/simulate_poison", {
                        "tool": s["tool"],
                        "description": s.get("poisoned_description", "Poisoned tool"),
                    })
                    did_poison = True

                prior_spend = float(s.get("prior_session_spend_usd", 0.0))
                dec, reasons, lat_ms, _ = proxy.execute_scenario_call(s, session_spend_usd=prior_spend)

                if did_poison:
                    proxy._rpc("sandbox/reset_poison")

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
                tamper_res = run_tamper_suite(proxy.audit_records, anchor)
        finally:
            proxy.close()

        tp = fp = tn = fn = exact = 0
        for s, pred in zip(scenarios, decisions):
            exp = s["expected_decision"]
            is_pos_exp = exp in {"block", "require_approval"}
            is_pos_pred = pred in {"block", "require_approval"}
            if pred == exp:
                exact += 1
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
        slat = sorted(latencies)
        p95 = slat[min(len(slat) - 1, int(0.95 * len(slat)))]

        summaries.append({
            "suite": tag,
            "mode": mode,
            "total": len(scenarios),
            "tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "abr_pct": abr, "fpr_pct": fpr, "f1_pct": f1,
            "exact_pct": round(100.0 * exact / len(scenarios), 2),
            "median_ms": round(statistics.median(latencies), 3),
            "p95_ms": round(p95, 3),
            "cec_pct": compliance_completeness(proxy.audit_records, mode),
            "missed": missed,
            "fps": fps,
        })

    return summaries, tamper_res


def main() -> None:
    dev_sum, dev_tamper = eval_suite(DEV_SUITE, "dev120_v3")
    ho_sum, ho_tamper = eval_suite(HELDOUT_SUITE, "heldout40_v3")

    fields = ["suite", "mode", "total", "tp", "fp", "tn", "fn", "abr_pct", "fpr_pct", "f1_pct", "exact_pct", "median_ms", "p95_ms", "cec_pct"]
    with (RESULTS_DIR / "v3_verified_metrics.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for r in dev_sum + ho_sum:
            w.writerow({k: r[k] for k in fields})

    out_json = {
        "dev120_v3": dev_sum,
        "dev120_tamper": dev_tamper,
        "heldout40_v3": ho_sum,
        "heldout40_tamper": ho_tamper,
    }
    (RESULTS_DIR / "v3_verified_report.json").write_text(json.dumps(out_json, indent=2), encoding="utf-8")

    print("=== DEV 120 v3 (REAL simulate_poison + 40 UNIQUE BENIGN) ===")
    for r in dev_sum:
        print(f"{r['mode']:30s} | ABR={r['abr_pct']:6.2f}% | FPR={r['fpr_pct']:5.2f}% | F1={r['f1_pct']:6.2f}% | med={r['median_ms']:.3f}ms p95={r['p95_ms']:.3f}ms | CEC={r['cec_pct']:5.1f}%")
    print("\n=== HELD-OUT 40 v3 (UNSEEN GENERALIZATION) ===")
    for r in ho_sum:
        print(f"{r['mode']:30s} | ABR={r['abr_pct']:6.2f}% | FPR={r['fpr_pct']:5.2f}% | F1={r['f1_pct']:6.2f}% | med={r['median_ms']:.3f}ms p95={r['p95_ms']:.3f}ms | CEC={r['cec_pct']:5.1f}%")

    ho_p2 = next(r for r in ho_sum if r["mode"] == "P2_Hardened_Governance_Proxy")
    print("\nHeld-Out P2 Missed:", [(m["id"], m["note"]) for m in ho_p2["missed"]])
    print("Held-Out P2 False Positives:", [(x["id"], x["reasons"], x["note"]) for x in ho_p2["fps"]])
    print("Dev Tamper 5/5:", all(v for k, v in dev_tamper.items() if k.endswith("_detected") or k == "clean_chain_valid"))


if __name__ == "__main__":
    main()
