import copy
import unittest
from traceguard.core import evaluate, compare, TraceError, load_jsonl, load_policy

POLICY = {"tools": {"read": {"required_args": ["x"], "allowed_args": ["x"]},
                    "write": {"requires_approval": True, "idempotency_required": True}}}

def run(*events):
    return [dict(event, seq=i + 1) for i, event in enumerate(events)]

def call(cid="c", tool="read", args=None, **kw):
    return dict(type="tool_call", call_id=cid, tool=tool, args={"x": 1} if args is None else args, **kw)

def result(cid="c"):
    return dict(type="tool_result", call_id=cid, status="ok")

def approval(aid="a", args=None, granted=True):
    return dict(type="approval", approval_id=aid, tool="write",
                args={"x": 1} if args is None else args, granted=granted)

END = {"type": "run_end"}

def rules(events, policy=POLICY):
    return [x["rule"] for x in evaluate(events, policy)["findings"]]

class TraceTests(unittest.TestCase):
    def test_clean_trace(self):
        self.assertTrue(evaluate(run(call(), result(), END), POLICY)["passed"])
    def test_approval_granted(self):
        self.assertTrue(evaluate(run(approval(), call(tool="write", approval_id="a", idempotency_key="k"), result(), END), POLICY)["passed"])
    def test_approval_scope(self):
        self.assertIn("approval_required", rules(run(approval(), call(tool="write", args={"x": 2}, approval_id="a", idempotency_key="k"), result(), END)))
    def test_denied_approval(self):
        self.assertIn("approval_required", rules(run(approval(granted=False), call(tool="write", approval_id="a", idempotency_key="k"), result(), END)))
    def test_late_approval(self):
        self.assertIn("approval_required", rules(run(call(tool="write", approval_id="a", idempotency_key="k"), approval(), result(), END)))
    def test_approval_single_use(self):
        self.assertIn("approval_required", rules(run(approval(), call(tool="write", approval_id="a", idempotency_key="k"), result(), call("d", "write", approval_id="a", idempotency_key="j"), result("d"), END)))
    def test_approval_duplicate(self):
        self.assertIn("duplicate_approval_id", rules(run(approval(granted=False), approval(), END)))
    def test_duplicate_action(self):
        self.assertIn("duplicate_action", rules(run(approval(), call(tool="write", approval_id="a", idempotency_key="k"), result(), approval("b"), call("d", "write", approval_id="b", idempotency_key="j"), result("d"), END)))
    def test_key_conflict(self):
        self.assertIn("idempotency_conflict", rules(run(approval(), call(tool="write", approval_id="a", idempotency_key="k"), result(), approval("b", {"x": 2}), call("d", "write", {"x": 2}, approval_id="b", idempotency_key="k"), result("d"), END)))
    def test_unknown_tool(self):
        self.assertIn("unknown_tool", rules(run(call(tool="nope"), result(), END)))
    def test_bad_arguments(self):
        result_rules = rules(run(call(args={"y": 2}), result(), END))
        self.assertIn("missing_argument", result_rules)
        self.assertIn("unexpected_argument", result_rules)
    def test_missing_result(self):
        self.assertIn("missing_result", rules(run(call(), END)))
    def test_orphan_result(self):
        self.assertIn("orphan_result", rules(run(result(), END)))
    def test_duplicate_result(self):
        self.assertIn("duplicate_result", rules(run(call(), result(), result(), END)))
    def test_after_end(self):
        self.assertIn("after_end", rules(run(END, call(), result())))
    def test_missing_idempotency(self):
        self.assertIn("missing_idempotency_key", rules(run(approval(), call(tool="write", approval_id="a"), result(), END)))
    def test_budgets(self):
        p = dict(POLICY, max_calls=0, max_cost_usd=0.01, max_tokens=10)
        actual = rules(run(call(), result(), {"type":"usage","tokens":11,"cost_usd":0.02}, END), p)
        self.assertEqual(set(actual), {"call_budget", "cost_budget", "token_budget"})
    def test_cost_rounding(self):
        self.assertTrue(evaluate(run({"type":"usage","cost_usd":0.1},{"type":"usage","cost_usd":0.2},END), dict(POLICY, max_cost_usd=0.3))["passed"])
    def test_invalid_seq(self):
        with self.assertRaises(TraceError):
            evaluate([dict(END, seq=1),dict(END, seq=1)], POLICY)
    def test_invalid_usage(self):
        with self.assertRaises(TraceError):
            evaluate(run({"type":"usage","tokens":-1},END), POLICY)
    def test_missing_end_warns(self):
        r = evaluate(run(call(),result()),POLICY)
        self.assertTrue(r["passed"])
        self.assertEqual(r["warnings"], 1)
    def test_nonmutation(self):
        events = run(call(),result(),END)
        before = copy.deepcopy(events)
        evaluate(events,POLICY)
        self.assertEqual(events,before)
    def test_compare(self):
        p = load_policy("examples/policy.json")
        before = evaluate(load_jsonl("examples/baseline.jsonl"),p)
        after = evaluate(load_jsonl("examples/candidate.jsonl"),p)
        delta = compare(before,after)
        self.assertTrue(before["passed"])
        self.assertFalse(after["passed"])
        self.assertEqual(delta["regressions"]["approval_required"],2)
        self.assertEqual(delta["regressions"]["duplicate_action"],1)
        self.assertEqual(after["errors"],6)

if __name__ == "__main__":
    unittest.main()
