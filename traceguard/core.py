"""Deterministic, side-effect-free agent trace auditing."""
from __future__ import annotations
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, asdict
from pathlib import Path
import hashlib
import json
import math
from typing import Any


class TraceError(ValueError):
    """Malformed event trace or policy."""


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    seq: int
    detail: str


def _canonical(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (ValueError, TypeError) as exc:
        raise TraceError("Arguments must be valid JSON") from exc


def fingerprint(tool: str, args: Mapping) -> str:
    return hashlib.sha256(_canonical([tool, args]).encode()).hexdigest()


def load_jsonl(path: str | Path) -> list[dict]:
    events = []
    with open(path, encoding="utf-8") as source:
        for n, line in enumerate(source, 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise TraceError(f"line {n}: invalid JSON") from exc
            if not isinstance(event, dict):
                raise TraceError(f"line {n}: expected object")
            events.append(event)
    return events


def load_policy(path: str | Path) -> dict:
    with open(path, encoding="utf-8") as source:
        policy = json.load(source)
    validate_policy(policy)
    return policy


def validate_policy(policy: dict) -> None:
    if not isinstance(policy, dict) or not isinstance(policy.get("tools"), dict):
        raise TraceError("policy.tools must be an object")
    for tool, spec in policy["tools"].items():
        if not isinstance(tool, str) or not tool or not isinstance(spec, dict):
            raise TraceError("invalid tool policy")
        for key in ("required_args", "allowed_args"):
            if key in spec and (not isinstance(spec[key], list) or
                                any(not isinstance(v, str) for v in spec[key])):
                raise TraceError(f"{tool}.{key} must be a string array")
        if "allowed_args" in spec and not set(spec.get("required_args", [])).issubset(spec["allowed_args"]):
            raise TraceError(f"{tool}: required args must be allowed")
        if "requires_approval" in spec and not isinstance(spec["requires_approval"], bool):
            raise TraceError(f"{tool}.requires_approval must be boolean")
        if "idempotency_required" in spec and not isinstance(spec["idempotency_required"], bool):
            raise TraceError(f"{tool}.idempotency_required must be boolean")
    for key in ("max_calls", "max_tokens"):
        if key in policy and (type(policy[key]) is not int or policy[key] < 0):
            raise TraceError(f"{key} must be a nonnegative integer")
    if "max_cost_usd" in policy and not _number(policy["max_cost_usd"]):
        raise TraceError("max_cost_usd must be finite and nonnegative")


def _number(v: Any) -> bool:
    return type(v) in (float, int) and math.isfinite(v) and v >= 0


def _string(event: dict, key: str) -> str:
    value = event.get(key)
    if not isinstance(value, str) or not value.strip():
        raise TraceError(f"event {event.get('seq')}: {key} must be a nonempty string")
    return value


def _args(event: dict) -> dict:
    value = event.get("args")
    if not isinstance(value, dict):
        raise TraceError(f"event {event.get('seq')}: args must be an object")
    _canonical(value)
    return value


def evaluate(events: list[dict], policy: dict) -> dict:
    """Replay observation events. Never invokes a tool or modifies input data."""
    validate_policy(policy)
    if not isinstance(events, list) or not events:
        raise TraceError("trace must contain at least one event")
    findings: list[Finding] = []
    calls: dict[str, int] = {}
    completed: set[str] = set()
    approvals: dict[str, tuple[str, bool]] = {}
    used_approvals: set[str] = set()
    keys: dict[str, str] = {}
    seen_actions: set[str] = set()
    attempts = 0
    tokens = 0
    cost = 0.0
    last_seq = 0
    terminated = False
    budget_reported: set[str] = set()

    def flag(rule: str, severity: str, seq: int, detail: str) -> None:
        findings.append(Finding(rule, severity, seq, detail))

    def budget(rule: str, value: float, limit: float, seq: int) -> None:
        if value > limit and rule not in budget_reported:
            flag(rule, "error", seq, f"Observed {value:g}; policy limit {limit:g}")
            budget_reported.add(rule)

    for event in events:
        if not isinstance(event, dict):
            raise TraceError("expected event object")
        seq = event.get("seq")
        if type(seq) is not int or seq <= last_seq:
            raise TraceError("seq values must be positive and strictly increasing")
        last_seq = seq
        kind = _string(event, "type")
        if terminated:
            flag("after_end", "error", seq, "Event occurred after run_end")
        if kind == "approval":
            aid = _string(event, "approval_id")
            tool = _string(event, "tool")
            args = _args(event)
            granted = event.get("granted")
            if type(granted) is not bool:
                raise TraceError(f"event {seq}: granted must be boolean")
            if aid in approvals:
                flag("duplicate_approval_id", "error", seq, "Approval ID was reused")
            else:
                approvals[aid] = (fingerprint(tool, args), granted)
        elif kind == "tool_call":
            attempts += 1
            cid = _string(event, "call_id")
            tool = _string(event, "tool")
            args = _args(event)
            sig = fingerprint(tool, args)
            if cid in calls:
                flag("duplicate_call_id", "error", seq, "Call ID was reused")
            else:
                calls[cid] = seq
            spec = policy["tools"].get(tool)
            if spec is None:
                flag("unknown_tool", "error", seq, f"Tool {tool!r} is not in policy")
                spec = {}
            missing = sorted(set(spec.get("required_args", [])) - set(args))
            if missing:
                flag("missing_argument", "error", seq, f"Missing keys: {', '.join(missing)}")
            if "allowed_args" in spec:
                extra = sorted(set(args) - set(spec["allowed_args"]))
                if extra:
                    flag("unexpected_argument", "error", seq, f"Unexpected keys: {', '.join(extra)}")
            if spec.get("requires_approval"):
                aid = event.get("approval_id")
                permission = approvals.get(aid) if isinstance(aid, str) else None
                if permission != (sig, True) or aid in used_approvals:
                    flag("approval_required", "error", seq,
                         "No prior, unconsumed approval for this exact tool and arguments")
                else:
                    used_approvals.add(aid)
            if spec.get("idempotency_required"):
                key = event.get("idempotency_key")
                if not isinstance(key, str) or not key.strip():
                    flag("missing_idempotency_key", "error", seq, "Side-effectful call lacks key")
                elif key in keys:
                    if keys[key] != sig:
                        flag("idempotency_conflict", "error", seq, "Key reused for different arguments")
                    else:
                        flag("duplicate_action", "error", seq, "Identical keyed action attempted twice")
                else:
                    keys[key] = sig
                if sig in seen_actions and isinstance(key, str) and keys.get(key) == sig:
                    if not any(f.seq == seq and f.rule == "duplicate_action" for f in findings):
                        flag("duplicate_action", "error", seq, "Exact action repeated under another key")
                seen_actions.add(sig)
            if "max_calls" in policy:
                budget("call_budget", attempts, policy["max_calls"], seq)
        elif kind == "tool_result":
            cid = _string(event, "call_id")
            if cid not in calls:
                flag("orphan_result", "error", seq, "Result has no earlier tool call")
            elif cid in completed:
                flag("duplicate_result", "error", seq, "Multiple results for one call")
            else:
                completed.add(cid)
            if event.get("status") not in ("ok", "error"):
                raise TraceError(f"event {seq}: status must be ok or error")
        elif kind == "usage":
            event_tokens = event.get("tokens", 0)
            event_cost = event.get("cost_usd", 0)
            if type(event_tokens) is not int or event_tokens < 0 or not _number(event_cost):
                raise TraceError(f"event {seq}: invalid usage")
            tokens += event_tokens
            cost += event_cost
            if "max_tokens" in policy:
                budget("token_budget", tokens, policy["max_tokens"], seq)
            if "max_cost_usd" in policy:
                # Compare at micro-dollar resolution to tolerate floating point summation.
                budget("cost_budget", round(cost, 6), policy["max_cost_usd"], seq)
        elif kind == "run_end":
            terminated = True
        else:
            flag("unknown_event", "warning", seq, f"Unsupported event type {kind!r}")

    for cid, seq in calls.items():
        if cid not in completed:
            flag("missing_result", "error", seq, f"Call {cid!r} has no result")
    if not terminated:
        flag("missing_end", "warning", last_seq, "Run has no terminal event")
    findings.sort(key=lambda f: (f.seq, f.rule, f.detail))
    counts = Counter(f.severity for f in findings)
    return {"passed": not counts["error"], "events": len(events), "calls": attempts,
            "tokens": tokens, "cost_usd": round(cost, 6),
            "errors": counts["error"], "warnings": counts["warning"],
            "findings": [asdict(f) for f in findings]}


def compare(baseline: dict, candidate: dict) -> dict:
    """Compare rule counts, not opaque aggregate scores or semantic accuracy."""
    before = Counter(f["rule"] for f in baseline["findings"] if f["severity"] == "error")
    after = Counter(f["rule"] for f in candidate["findings"] if f["severity"] == "error")
    regression = {r: after[r] - before[r] for r in sorted(after) if after[r] > before[r]}
    improved = {r: before[r] - after[r] for r in sorted(before) if before[r] > after[r]}
    return {"regressions": regression, "improvements": improved,
            "candidate_passed": candidate["passed"], "baseline_errors": baseline["errors"],
            "candidate_errors": candidate["errors"], "cost_delta_usd": round(candidate["cost_usd"] - baseline["cost_usd"], 6),
            "token_delta": candidate["tokens"] - baseline["tokens"]}
