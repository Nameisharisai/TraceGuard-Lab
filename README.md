# TraceGuard Lab

**Replay AI-agent traces against explicit policies. Catch unsafe workflow regressions before shipping.**

TraceGuard is an original, AI-assisted engineering prototype, designed to demonstrate how an agent can be evaluated on its observable actions rather than on the fluency of its final answer. It runs entirely offline, without model keys or paid services. It never executes the recorded tools.

## Why this exists

Imagine an AI agent that drafts quotations for a business. A person approves a quote for two items, but the agent tries to send a quote for twenty items and repeats the request after a timeout. A language model can describe that run convincingly even when it is unsafe. TraceGuard audits the event sequence and identifies exactly where the approval, idempotency, result, and budget policies were violated.

## Quick start

Python 3.10+; no third-party dependencies required. From the repository root:

```sh
python -m unittest discover -s tests -v
python -m traceguard --policy examples/policy.json --trace examples/baseline.jsonl
python -m traceguard --policy examples/policy.json --trace examples/candidate.jsonl --baseline examples/baseline.jsonl --output report.json --html report.html
```

The final command is expected to exit with status **1** because the candidate deliberately violates policies. Open report.html in your browser to inspect the evidence.

| Exit code | Meaning |
|---|---|
| 0 | No error-level policy violations |
| 1 | Policy violations found |
| 2 | Trace or policy could not be read or validated |

## What the demonstration proves

The supplied baseline and candidate are **synthetic**. No real email, payment, inventory lookup, or customer action is performed.

| Metric | Baseline | Candidate |
|---|---:|---:|
| Error findings | 0 | 6 |
| Tool attempts | 2 | 3 |
| Recorded tokens | 800 | 3,000 |
| Recorded cost (USD) | 0.01 | 0.06 |

The candidate violates approval scope twice, repeats a side effect, lacks a tool result, and exceeds both the token and cost policy limits. The evaluator compares rule counts rather than disguising failures behind one aggregate score.

## How it works

```
JSONL trace + policy JSON
        |
        v
  strict event validation
        |
        v
  deterministic replay (no tool execution)
  | approval ledger | idempotency ledger | call/result ledger | budget |
        |
        v
  evidence findings by event sequence
        |
        +---- JSON report / CI exit code
        +---- standalone HTML report
        +---- baseline comparison (optional)
```

The trace is an ordered sequence of JSON objects, one per line. Each object contains a strictly increasing positive integer `seq` and a `type`. Supported events:

| Type | Required fields |
|---|---|
| approval | approval_id, tool, args, granted |
| tool_call | call_id, tool, args; approval_id / idempotency_key when required |
| tool_result | call_id, status (ok or error) |
| usage | tokens and/or cost_usd (nonnegative) |
| run_end | no additional fields |

The policy maps tool names to required and allowed argument keys and toggles approval/idempotency checks. It may also specify max_calls, max_tokens and max_cost_usd. An approval must be granted before the tool call and match the canonical tool name and argument JSON exactly. A consumed approval cannot authorize a second action. A recorded key appearing twice is an attempted duplicate, not proof that the external system executed twice.

### Integrating with a real workflow

1. Instrument your agent executor to emit the documented JSONL events in a trusted, chronological order. Capture exact tool arguments or consistently pseudonymize sensitive values before exporting.
2. Define which tool actions need explicit approval or idempotency and set budgets for one run.
3. Store a reviewed trace as the baseline. Evaluate new runs in CI or a staging replay job.
4. Investigate error findings by sequence number. Compare rule regressions across versions.
5. Keep your live execution guard independent: enforce permissions and atomic deduplication before side effects occur.

The project deliberately doesn't require an LLM to judge deterministic safety properties. Add task-specific semantic evaluations separately if you need to evaluate answer quality.

## Implementation map

- traceguard/core.py — schema checks, canonical fingerprints, event replay and baseline comparison
- traceguard/report.py — standalone HTML report with escaped evidence
- traceguard/__main__.py — CLI and exit codes
- examples/ — synthetic policy, good and bad traces
- tests/ — unit, regression, report escaping and command-line tests
- .github/workflows/ci.yml — tests and demo smoke checks on supported Python versions

## Limitations and production adoption

This is a tested, production-oriented **prototype**, not a production security certification or a turnkey runtime enforcement system. It audits what the trace contains; a compromised or incomplete logger can hide actions. A passing trace says nothing about factual or semantic correctness. No authentication, durable ingestion, concurrent execution, centralized storage, encryption, or telemetry-provider adapters are implemented. Cost values are supplied by the caller; they are not billing records. The rules currently detect attempts, not whether a remote service actually committed a side effect.

For production, use authenticated, append-only event storage, a trace schema/versioning contract, log privacy controls, reliable instrumentation, and an independent live authorization gateway. Add representative workload tests and a review of your own threat model before relying on it.

## Authorship

Created with AI assistance as a portfolio learning prototype. The code and synthetic examples are original; the maintainers should review, run and understand the implementation before representing it as their own independent work. No third-party code or real customer data is included.
