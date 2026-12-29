"""Command line interface."""
import argparse
from pathlib import Path
import json
import sys
from .core import load_policy, load_jsonl, evaluate, compare, TraceError
from .report import render_html

def main(argv=None):
    parser = argparse.ArgumentParser(description="Replay AI-agent traces against explicit policies.")
    parser.add_argument("--policy", required=True)
    parser.add_argument("--trace", required=True)
    parser.add_argument("--baseline", help="Optional baseline trace")
    parser.add_argument("--output", help="Write JSON report to this path as well")
    parser.add_argument("--html", help="Write a standalone HTML evidence report")
    args = parser.parse_args(argv)
    try:
        policy = load_policy(args.policy)
        result = evaluate(load_jsonl(args.trace), policy)
        if args.baseline:
            result = {"candidate": result, "comparison": compare(evaluate(load_jsonl(args.baseline), policy), result)}
        encoded = json.dumps(result, indent=2, ensure_ascii=False)
        if args.output:
            Path(args.output).write_text(encoded + "\n", encoding="utf-8")
        if args.html:
            Path(args.html).write_text(render_html(result), encoding="utf-8")
        print(encoded)
        return 0 if result.get("candidate", result)["passed"] else 1
    except (OSError, TraceError, ValueError) as exc:
        print(f"traceguard: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
