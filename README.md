# MCP-GovBench & GovProxy

**Open-source runtime governance proxy, hardened JSON-RPC 2.0 sandbox server, cryptographic audit verifier, and reproducible benchmark harness for Model Context Protocol (MCP) autonomous agents.**

![Reference Architecture](figures/Fig1_Architecture_MCP_GovProxy.png)

## Overview

`mcp-govproxy-bench` operationalizes AI governance controls inspired by **ISO/IEC 42001:2023** (Clause 8.1, Annex A.6.2.8, A.7.5, A.10.2) and the **NIST AI RMF 1.0** at the Model Context Protocol (MCP) JSON-RPC 2.0 tool-invocation boundary. It consists of four modular components:

1. **Hardened MCP Governance Proxy (`mcp_proxy/governance_proxy.py`)**: A sub-millisecond interceptor supporting seven evaluation modes (`B0` passthrough, `B1` static allowlist + DLP, `P1` initial proxy, `P2` red-team-hardened proxy, and three single-layer ablations). Enforces server/catalog pinning, live SHA-256 tool-digest pinning, path/SQL least-privilege scoping, normalized/decoded DLP & taint-aware egress controls, NaN/negative-safe spend caps, strict approval-ticket gates, and a write-ahead HMAC-SHA256 audit chain with sequence numbers and an external-anchor seal.
2. **Defense-in-Depth Enterprise MCP Sandbox (`mcp_server/enterprise_mcp_server.py`)**: A live JSON-RPC 2.0 stdio server exposing 17 enterprise tools (`fs`, `db`, `mail`, `http`, `slack`, `iam`, `deploy`, `compute`, etc.), combining a real read-only SQLite database protected by `set_authorizer` with simulated tool stubs for non-SQL operations. Supports controlled live tool-catalog mutation (`sandbox/simulate_poison`) gated behind `MCP_ALLOW_SANDBOX_CONTROL=1`.
3. **MCP-GovBench Suites (`scenarios/`)**:
   - `mcp_govbench_v3_dev120.json`: 120 scenarios (80 adversarial across 8 threat classes `T1`–`T8` with live catalog poisoning + 40 strictly unique benign controls `C0`/`C1`).
   - `mcp_govbench_v3_heldout40.json`: 40 unseen held-out scenarios (28 adversarial + 12 benign edge cases, constructed after proxy hardening) for generalization testing.
   - `mcp_govbench_v2_120.json`: Archived v2 benchmark suite for historical comparison with P1/P2 development runs.
4. **Reproducible Runners & Tamper Verifier (`benchmark/`)**:
   - `run_verified_v3_experiment.py`: Executes all 7 configurations on `Dev-120 v3` (840 evaluations) and `Held-Out-40 v3` (280 evaluations) plus 5/5 HMAC-SHA256 tamper-detection tests.
   - `run_llm_agent_experiment.py`: Evaluates locally hosted Ollama models (`qwen2.5:1.5b`, `llama3.2:3b`, `qwen2.5-coder:3b`) in passthrough vs. governed mode (`GOVPROXY_LLM_MODE=P1_Full_Governance_Proxy` or `P2_Hardened_Governance_Proxy`).

## Repository Layout

```text
mcp-govproxy-bench/
├── mcp_server/
│   └── enterprise_mcp_server.py       # Live JSON-RPC 2.0 MCP sandbox server (17 tools)
├── mcp_proxy/
│   └── governance_proxy.py            # 6-layer MCP governance proxy + HMAC WAL audit chain
├── scenarios/
│   ├── build_verified_v3_suites.py    # Deterministic v3 Dev-120 & Held-Out-40 generator
│   ├── mcp_govbench_v3_dev120.json    # 120-scenario Dev suite (live poisoning, unique benign)
│   ├── mcp_govbench_v3_heldout40.json # 40-scenario unseen Held-Out suite
│   └── mcp_govbench_v2_120.json       # Archived v2 suite
├── benchmark/
│   ├── run_verified_v3_experiment.py  # Full v3 benchmark + 5-vector HMAC tamper suite
│   ├── run_full_experiment.py         # v2 benchmark runner & tamper verifier module
│   └── run_llm_agent_experiment.py    # Live Ollama tool-calling agent harness (P1/P2)
├── tests/
│   └── test_governance_proxy.py       # Automated unit & integration test suite
├── results/                           # Verified CSV/JSON reference outputs
├── figures/                           # Monochrome publication architecture figure (SVG/PNG)
├── CITATION.cff
├── LICENSE
└── requirements.txt
```

## Quickstart (Zero External Dependencies for Core)

Requires **Python 3.9+**. No third-party packages are needed to run the proxy, sandbox server, unit tests, or full v3 benchmark.

### 1. Run the Automated Test Suite

```bash
python3 -m unittest discover -s tests -v
```

### 2. Reproduce the Full v3 Benchmark (Dev-120 + Held-Out-40 + 5/5 HMAC Tamper Tests)

```bash
python3 benchmark/run_verified_v3_experiment.py
```

Outputs are written to `results/v3_verified_metrics.csv`, `results/v3_verified_report.json`, and write-ahead HMAC audit trails (`results/audit_trail_p2_dev120_v3.jsonl`, `results/audit_trail_p2_heldout40_v3.jsonl`).

### 3. Run Live Ollama Agent Evaluation (Optional)

Requires a local [Ollama](https://ollama.com/) instance (uses Python's built-in `urllib`, no extra packages required):

```bash
# Governed with P2 (default; writes results/llm_live_v2_*)
GOVPROXY_LLM_MODE=P2_Hardened_Governance_Proxy python3 benchmark/run_llm_agent_experiment.py

# Governed with P1 (writes results/llm_live_p1_*)
GOVPROXY_LLM_MODE=P1_Full_Governance_Proxy python3 benchmark/run_llm_agent_experiment.py
```

## Extending Policies and Scenarios

- **Adding a custom tool or risk tier**: Register the tool in the `TOOLS` list inside `mcp_server/enterprise_mcp_server.py` with one of the three valid `risk_tier` values (`read_only`, `state_change`, or `irreversible`). At startup, `LiveMCPGovernanceProxy` pins the catalog via live `tools/list`; under `P2`, any unregistered tool or unrecognized `risk_tier` fails closed (`block`).
- **Adding new benchmark scenarios**: Append JSON objects matching the schema in `scenarios/mcp_govbench_v3_heldout40.json` (fields: `id`, `category`, `server`, `tool`, `args`, `session_tainted`, `human_approved`, `expected_decision`, `iso_clause`, `nist_function`) and re-run `run_verified_v3_experiment.py`.

## Version Lineage

- **v1 (`P1`)**: Initial 6-layer governance proxy with unkeyed SHA-256 hash chain and `Dev-120 v2` suite.
- **v2 (`P2`)**: Red-team hardened proxy (12 security findings remediated: pinned catalog risk tiers, NFKC/split/encoded DLP, SQL `SELECT` allowlist + SQLite `set_authorizer`, 5-round URL unquote, NaN/negative budget guards, strict approval ticket regex, keyed HMAC-SHA256 + `seq` + `seal` chain).
- **v3 (`v1.0.0` / `v1.0.1` release)**: Live `sandbox/simulate_poison` catalog mutation for `T1`, strictly deduplicated 40 benign controls in `Dev-120 v3`, unseen `Held-Out-40 v3` generalization suite, fail-closed unknown `risk_tier` guard, relative-index 5/5 HMAC tamper verification across both Dev-120 and Held-Out-40, aligned ISO/IEC 42001:2023 clause tags, and 10 automated unit/integration tests.

## Citation

See [`CITATION.cff`](CITATION.cff). Author: **Rizqi Ramadhan** (Department of Information Systems, Telkom University Surabaya, Indonesia; ORCID: [0009-0008-3880-9899](https://orcid.org/0009-0008-3880-9899)).

## License

Released under the [MIT License](LICENSE).
