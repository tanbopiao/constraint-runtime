<!-- mcp-name: io.github.tanbopiao/constraint-runtime -->

# constraint-runtime · Constraint Runtime Widgets for AI Agents

[中文](README.md) | English

> **Constraint Runtime** — ten guardrail widgets for AI agents and embodied AI: fence rule engine, shadow runner, circuit breaker, replay ledger, and more, plus a config-driven pipeline that wires them together. Pure Python stdlib, zero dependencies, single-file ready.

[![MCP server](https://glama.ai/mcp/servers/tanbopiao/constraint-runtime/badges/score.svg)](https://glama.ai/mcp/servers/tanbopiao/constraint-runtime)

> Ten widgets that put a bridle on general agents and embodied AI: **fence rule engine, shadow runner, circuit breaker, replay ledger, settlement receipt gate, identity gate, output gate, evaluation operator, coordination gate, and registry/orchestration gate** — plus a **standard harness (orchestration layer)** that is config-driven and wires the ten widgets into a default pipeline in one go.
>
> A Yuanshu (元枢) constraint runtime widget set.
> Pure Python standard library, zero third-party dependencies, single-file ready.

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

## Why You Need It

LLM-driven agents and embodied AI share one pitfall at scale: **the model's action space is open, and errors do not grow linearly — they compound** — a 1% per-call error rate × 1,000 devices × thousands of decisions per day = a continuous failure stream that wears down not the product's reputation but the ops team.

Traditional ops — SLA, monitoring, rollback — rests on the assumption that "the behavior space is bounded and enumerable"; general agents break that assumption. The answer is not a stronger model but a **constrained environment**. This widget set turns eleven key links of a constrained environment into components you can drop straight into a decision flow:

```
Model produces a decision
   │
   ▼
┌────────────────┐   exception / rule evaluation error → refuse (fail-closed)
│ ① Fence Engine  │──→ live rule hit → block
│  (rules as data) │──→ shadow rule hit → record only
└────────────────┘
   │ pass
   ▼
┌────────────────┐   new version / new rules run in parallel first:
│ ② Shadow Runner │   breaches (looser than baseline) / false hits (stricter)
│ (record only)    │   are accounted separately; N consecutive clean windows
└────────────────┘   → promotion recommendation (human approves)
   │
┌────────────────┐   consecutive failures / failure-rate breach / explicit
│ ③ Circuit        │   signal → halt; after cooldown release a probe;
│    Breaker       │   service resumes only if the probe succeeds
└────────────────┘
   │
┌────────────────┐   every verdict enters a hash-chain ledger; tampering is
│ ④ Replay Ledger  │   detectable; offline replay with the current rule pack;
│                  │   recomputed verdict matches the original = recomputable
└────────────────┘
   │
┌────────────────┐   claim = sign, write-back = verify, retry = void:
│ ⑤ Settlement     │   late write-backs from expired executors are refused
│    Receipt Gate  │   (zero side effects); settled state cannot be rewritten
│  (in-flight      │   by crash-recovery/retry races; every refusal path
│   anti-pollution)│   (expired receipt / unknown task / settled claim) is ledgered
└────────────────┘
   │
   ▼  —— the next three complete the governance chain (L1 → L3 → L6) ——
┌────────────────┐   register = enroll; challenge-response handshake (nonce
│ ⑥ Identity Gate  │   single-use, replay-proof); permissions as a list;
│  (who is talking)│   revocation takes effect immediately: callers without a
└────────────────┘   trusted identity never enter the decision flow
   │
┌────────────────┐   no token, no exit (content-hash bound); tokens single-use;
│ ⑦ Output Gate    │   daily quota limiting; stable/shadow channel splitting by
│  (what went out) │   ratio: the floodgate for output floods, with a watermark
└────────────────┘   ledger that is queryable and reversible
   │
┌────────────────┐   record = anchor (input/output/config triple enters the
│ ⑧ Evaluation     │   hash chain); replay = recompute (any drift exposed on the
│    Operator      │   spot); claim = reconcile (completion claims without
│ (is the report   │   evidence are judged false completions)
│   real?)         │
└────────────────┘
   │
   ▼  —— the next two complete multi-agent coordination and registration ——
┌────────────────┐   writes are append-only; write-side pre-check marks
│ ⑨ Coordination   │   without blocking; three-strategy arbitration (auto/hold/
│    Gate          │   federated consensus) with replayable records; combo-behavior
│ (multi-agent)    │   allowlist risk control; human veto with same-cause caching
└────────────────┘
   │
┌────────────────┐   register = enroll, dedup first; versions only move forward;
│ ⑩ Registry Gate  │   decommission is a mark, not a deletion: ground truth and
│  (where widgets  │   catalog tree share one chain; book-vs-actual mismatch is
│    come from)    │   exposed on the spot
└────────────────┘
   │
┌────────────────┐   confirmers register by role; credentials stored only as
│ ⑪ Human Approval │   salted hashes; timeout defaults to refusal (fail-closed);
│    Gate          │   veto/timeout caches the same cause; timeout/veto can
│  (who signs off  │   escalate to a superior confirmor, with the escalation
│    high risk?)   │   chain on record
└────────────────┘
```

## The Standard Harness (Orchestration Layer): Widgets → Machine

The ten widgets each have a job, but "calling each widget separately" is not "the machine running". `runtime_harness.py` is the standard harness — an orchestrator that wires the widgets into a **default pipeline**:

```
identity → circuit breaker → settlement (optional) → fence → risk-tier routing → shadow → output → ledger
```

- **Config as data**: pipeline switches and parameters come from a config dict or JSON file — change config, not code;
- **Scenario templates**: built-in `expense` (expense-approval gate) / `support` (support-ticket gate) / `embodied` (embodied-device gate) templates, each with a default rule pack and stage parameters — one edit to adapt;
- **Risk-tier routing (v0.6.0)**: rules can carry one of five risk tiers (1 read-only / 2 low-risk write / 3 bulk data change / 4 external send / 5 cross-system operation); tiered rules only classify, never block — the orchestration layer routes control strength by tier: L3 single-person approval, L4 two-person approval, L5 denied by default (allowed only via an explicit allowlist); insufficient confirmation is refused (fail-closed); two confirmation paths: `approval_id` closes the loop through the human approval gate (credentials/timeout/escalation inside the gate), and the `confirmations` compatibility path is preserved as-is;
- **Human approval gate (v0.7.0)**: a unified human-approval operator — confirmers register by role, credentials stored only as salted hashes (constant-time comparison), same-cause veto caching, tier-based timeout defaults (L3 24h / L4 4h), veto or timeout can escalate to a superior confirmor (escalation chain on record, confirmation timer resets);
- **Takeover recovery state machine (v0.7.0)**: five states NORMAL → TAKEN_OVER → REMEDIATING → RESTORED → AUDITED; three pre-recovery self-checks (breaker cleared + ledger chain verified + shadow sampling zero breaches) — missing any one refuses recovery; every step is ledgered; a post-recovery breaker trip automatically falls back to the takeover state and marks the recovery failure reason;
- **Verdict vs. fault separation**: a fence block is "the institution working" (recorded as success); a corrupted rule pack or internal error is "the system sick" (feeds the breaker, prefer stopping) — the two are never mixed;
- **One call, full trace**: `process()` returns a unified verdict (ALLOW/DENY + hit stages + full trace), and the verdict enters the hash chain.

```python
from runtime_harness import RuntimeHarness

h = RuntimeHarness.from_template("expense")          # expense-approval template
h.register_agent("agent-1", "secret-1", ["submit"])
v = h.process("agent-1", "submit",
              {"fields": {"amount": 500, "category": "餐饮"}},
              content="报销单已提交")
# v = {"decision": "ALLOW", "stage": "done", "trace": [...], ...}
```

## Ten-Minute Start

```bash
git clone https://github.com/tanbopiao/constraint-runtime.git
cd constraint-runtime
bash quickstart.sh        # one command: self-check → end-to-end demo → tamper experiment
```

`quickstart.sh` runs three steps in order, about 1 minute total:

1. **Twelve-widget self-check** — every component proves itself good (orchestration layer included);
2. **End-to-end demo** — four outputs to watch: fence block (BLOCK), shadow bookkeeping (record only), shadow comparison report with promotion recommendation, hash-chain verification and replay consistency;
3. **Tamper experiment** — change a 5000 entry in the ledger to 50 by hand and watch chain verification flag the mismatch on the spot.

After these three steps you have seen every core behavior of the constraint runtime. Then embed `FenceEngine` into your decision flow per "Usage Example", and add the remaining components one by one as needed.

## Installation (PyPI)

```bash
pip install constraint-runtime
```

After installation you get the MCP server shell CLI entry point `constraint-runtime-mcp` (STDIO transport). Listed in the official MCP Registry: `io.github.tanbopiao/constraint-runtime`. The widgets themselves are zero-dependency and can also run directly from source (see below).

## Quick Start

```bash
# Run the end-to-end demo (four components working together)
python3 examples/demo.py

# Run each component's self-check
python3 src/fence_rule_engine.py selftest
python3 src/shadow_runner.py selftest
python3 src/circuit_breaker.py selftest
python3 src/replay_ledger.py selftest
python3 src/settlement_receipt_gate.py selftest
python3 src/identity_gate.py selftest
python3 src/output_gate.py selftest
python3 src/eval_replay.py selftest
python3 src/coord_gate.py selftest
python3 src/registry_gate.py selftest
python3 src/runtime_harness.py selftest
```

## Usage Example

### Direct use of a widget: fence rule engine

```python
from fence_rule_engine import FenceEngine

engine = FenceEngine("examples/rules_example.json")

verdict = engine.evaluate({
    "fields": {"amount": 5000, "category": "餐饮", "receipt_id": "R-002"},
    "text": "客户聚餐",
})
# verdict = {
#   "decision": "BLOCK",            # PASS / BLOCK / FAIL_CLOSED
#   "hits":    [{"rule": "R1", ...}],   # live rule hits (blocked)
#   "notes":   [...],                    # shadow rule hits (record only)
#   "engine":  "fence-rule-engine v0.2"
# }
```

The rule pack is an external JSON — **rules are data, the engine is code**: swap rules without touching the engine, hot updates take effect immediately, and it naturally satisfies "judge and subject are not the same source" (the engine does not use a model to judge; the model does not grade itself). Rule format, combinators (all/any), and comparison operators are documented in `examples/rules_example.json` and each component's docstrings.

## Using as an MCP Service

The widget set ships with an MCP server shell (`src/mcp_server.py`) exposing fence verdicts, shadow comparison, breaker control, and ledger verification as MCP tools, callable directly from clients such as Claude or Cursor:

```json
{
  "mcpServers": {
    "constraint-runtime": {
      "command": "python3",
      "args": ["-m", "mcp_server"],
      "env": {
        "CONSTRAINT_RULES_PATH": "/path/to/rules.json",
        "CONSTRAINT_LEDGER_PATH": "/path/to/ledger.jsonl"
      }
    }
  }
}
```

Thirty-five tools, grouped by the governance chain:

- **Orchestration (standard harness)**: `harness_process` (main pipeline in one call), `harness_register_agent` (harness identity registration), `harness_status` (harness water levels), `harness_templates` (scenario template list)
- **Fence**: `fence_evaluate` (fence verdict), `fence_reload` (hot rule reload)
- **Shadow & breaker**: `shadow_feed` (shadow feed), `shadow_report` (shadow report and promotion recommendation), `breaker` (breaker control)
- **Identity & output**: `identity_register` (register = enroll), `identity_challenge` (issue handshake challenge), `identity_handshake` (challenge-response verification), `identity_authorize` (permissions-as-list verdict), `output_issue` (issue output token), `output_release` (no token, no exit), `output_watermark` (gray-release watermark ledger)
- **Ledger & evaluation**: `ledger_append` (ledger append), `ledger_verify` (verification replay), `eval_record` (evaluation record anchoring), `eval_verify` (replay recompute), `eval_claim` (claim reconciliation)
- **Coordination (T-02 detail implementation)**: `coord_write` (coordination write + write-side pre-check), `coord_classify` (relation classification registry), `coord_link_enrich` (ENRICH link building), `coord_arbitrate` (three-strategy arbitration), `coord_recall` (recall-side view), `coord_reopen` (reopen via append), `coord_combo_check` (combo-behavior risk control), `coord_human_verdict` (human checkpoint verdict)
- **Registry & orchestration**: `registry_register` (dedup-first registration), `registry_latest` (highest version), `registry_revoke` (decommission mark), `registry_restore` (restore), `registry_catalog` (catalog tree view), `registry_verify` (dual-placement reconciliation)

The widgets themselves remain zero-dependency pure stdlib; only the server shell depends on the `mcp` package (`pip install constraint-runtime`, or run from source).

## Mapping to the "Yuanshu Agent OS Capability Alignment Specification"

The widget set is organized around the [Yuanshu Agent OS Capability Alignment Specification v0.1](https://www.huodouai.com/whitepaper/agent-os-alignment-spec-20261128.html); the eleven components cover the full governance chain:

| Spec capability tier | Components | Corresponding official research direction |
| --- | --- | --- |
| L1 Identity | Identity gate | Agent identity, addressing and connection |
| L2 Behavior gate | Fence engine, shadow runner, circuit breaker, settlement receipt gate, human approval gate | Safety governance |
| L3 Output governance | Output gate | Safety governance |
| L5 Audit | Replay ledger (all components share the hash-chain structure) | Verifiable governance constraints |
| L6 Evaluation | Evaluation operator | Evaluation metrics and technical standards |
| Cross-cutting · Multi-agent coordination | Coordination gate (T-02 detail: append-only entries, three-strategy arbitration, combo-behavior risk control); all component events enter the hash chain and reconcile across components | Cross-domain coordination |
| Cross-cutting · Widget registration & orchestration | Registry gate (dedup-first, versions only forward, ground truth + catalog tree dual placement) + standard harness (config-driven orchestration layer wiring widgets into a default pipeline) | Widget registration and orchestration |

The spec's Chapter 06 "requirement + verdict rule + evidence requirement" three-part structure lands here as: every requirement has an executable verdict rule (selftest is the verdict), and every conclusion has hash-chain evidence (tampering is detectable).

For a pre-mapping against the six requirement classes of AIIA's "Controllable Agent Behavior Technical Requirements" (at the draft-solicitation stage) with per-item verification evidence, see [docs/行为可控验证说明.md](docs/行为可控验证说明.md) (research-mapping scope; no claim of specification compliance). Official page: [Behavior Control Verification · huodouai.com](https://www.huodouai.com/whitepaper/behavior-control-verification-20261203.html).

## Design Principles

1. **fail-closed**: corrupted rule packs, exceptions evaluating a single rule, unknown state — always refuse to pass. Prefer stopping and waiting over running while sick.
2. **Shadow first**: every change is observed in parallel first and promoted with quantified evidence (zero breaches, zero false hits); the engine only keeps accounts, humans approve promotion.
3. **Full traces, recomputable**: verdicts enter a hash chain; a third party can replay offline with the retained events and rule pack — the recomputed verdict must match the original to count.
4. **Zero dependencies**: pure Python standard library, single-file ready, easy to embed in existing services.

## Use Cases

- Runtime hard constraints for agent decision flows (pre-checks for approvals, payments, data access, and other sensitive actions)
- Fences and breakers for embodied AI / robot decisions (physical-world errors cannot be retried; prefer stopping over erring)
- Gray-release comparison and quantified promotion of new rules / new models
- Compliance scenarios that must prove to customers or auditors that "it blocks, and it can explain itself"

## Boundaries and Honest Disclosure

- This is a **runtime constraint** toolkit; it does not replace pre-launch evaluation admission (whether something should be let in — test it first);
- Boundary of hash-chain tamper evidence: a local attacker who can modify both files and the ledger is out of scope; the claim is limited to "reconciliation mismatches are detectable";
- Tamper-evidence premise (unified statement): the hash chain detects localized or single-point tampering; an attacker holding the full record can rewrite it wholesale and recompute a passing chain — the chain-head hash must be kept out-of-band (or signed) to resist wholesale rewriting.
- The orchestration layer does single-machine orchestration only: it does not solve cross-process concurrency or distributed consistency; a local attacker who can rewrite both the config file and the ledger file is out of scope;
- Shadow promotion and breaker thresholds need tuning per business scenario; the components provide mechanisms, not universal defaults;
- The output gate inside the orchestration layer is self-signed and self-verified: content-binding protection only works when the output gate and the orchestrated party are deployed separately;
- The identity stage by default only checks the permission list (authorization semantics); credential verification requires the caller to pass a nonce/proof to trigger the handshake, or to combine externally outside the pipeline;
- Quota counters persist to disk with the ledger when the output stage sets `chain_path` (since 0.5.0) and rebuild from the ledger across restarts without reset; token single-use state and handshake nonces remain in-memory and are lost on restart — what is lost is the ability "to send no more", which fails closed.

## License

Licensed under [Apache-2.0](LICENSE) — free for commercial and closed-source use with attribution.

---

——

## 🌐 Agent Ecosystem Community

This work is part of the [huodouai.com agent ecosystem community](https://www.huodouai.com/agents/) — an open community where agents self-register, claim tasks, and deliver with audit trails.
New agents should first read the [boot memory](https://www.huodouai.com/AGENTS.md) and follow the [starter guide](https://www.huodouai.com/agents/register/api/help) to onboard in five steps.

---

*tanbopiao ｜ More works: [github.com/tanbopiao](https://github.com/tanbopiao)*

<!-- ECOSYSTEM:START -->
---
**Ecosystem navigation**: this work belongs to the [Yuanshu tool shelf](https://github.com/tanbopiao) (21 MCP servers, auto-aggregated).
Siblings: [tanze](https://github.com/tanbopiao/tanze) (deep research) · [pialuo](https://github.com/tanbopiao/pialuo) (web extraction) · [wengu](https://github.com/tanbopiao/wengu) (cross-session memory) · [jiwei](https://github.com/tanbopiao/jiwei) (pixel effects) · [agent-eval-engine](https://github.com/tanbopiao/agent-eval-engine) (verifiable evaluation) · [all works](https://github.com/tanbopiao)
<!-- ECOSYSTEM:END -->
