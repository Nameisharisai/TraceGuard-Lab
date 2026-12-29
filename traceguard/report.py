"""Generate a standalone, escaped HTML report for human review."""
from html import escape


def render_html(report: dict) -> str:
    candidate = report.get("candidate", report)
    comparison = report.get("comparison")
    verdict = "PASS" if candidate["passed"] else "FAIL"
    tone = "pass" if candidate["passed"] else "fail"
    fields = [("Observed events", candidate["events"]), ("Tool attempts", candidate["calls"]),
              ("Tokens", candidate["tokens"]), ("Cost (USD)", f'{candidate["cost_usd"]:.6f}'),
              ("Errors", candidate["errors"]), ("Warnings", candidate["warnings"])]
    cards = "".join(f'<div class="card"><span>{escape(k)}</span><strong>{escape(str(v))}</strong></div>' for k, v in fields)
    rows = "".join(f'<tr><td>{f["seq"]}</td><td>{escape(f["severity"])}</td><td><code>{escape(f["rule"])}</code></td><td>{escape(f["detail"])}</td></tr>' for f in candidate["findings"])
    if not rows:
        rows = '<tr><td colspan="4">No policy findings.</td></tr>'
    delta = ""
    if comparison:
        rules = []
        for label, key in [("Regressions", "regressions"), ("Improvements", "improvements")]:
            items = comparison[key]
            value = ", ".join(f"{k}: {v:+d}" if key == "regressions" else f"{k}: {-v:+d}" for k, v in items.items()) or "None"
            rules.append(f"<p><b>{label}:</b> {escape(value)}</p>")
        delta = f'<section><h2>Baseline comparison</h2><p>Errors: {comparison["baseline_errors"]} → {comparison["candidate_errors"]}</p>{"".join(rules)}<p>Token delta: {comparison["token_delta"]:+d}; USD cost delta: {comparison["cost_delta_usd"]:+.6f}</p></section>'
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>TraceGuard Lab · Evaluation report</title>
<style>
:root{{--bg:#f5f7fb;--ink:#172440;--line:#dbe3f0;--muted:#54647d;--blue:#1754bd;--red:#a52929;--green:#06683e}}
*{{box-sizing:border-box}}body{{background:var(--bg);color:var(--ink);font:15px/1.6 system-ui,sans-serif;margin:0}}
main{{max-width:1080px;margin:auto;padding:36px 24px}}header{{padding:30px;background:#152744;color:white;border-radius:12px}}
h1{{margin:0;font-size:2rem}}header p{{margin:8px 0 0;color:#d7e4ff}}.badge{{display:inline-block;font-weight:800;border-radius:8px;padding:4px 14px;margin:12px 0;background:#fff}}
.pass{{color:var(--green)}}.fail{{color:var(--red)}}section{{background:white;border:1px solid var(--line);border-radius:12px;padding:22px;margin-top:20px}}h2{{margin:0 0 14px;font-size:1.25rem}}
.metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(135px,1fr));gap:12px;margin-top:22px}}.card{{background:white;border:1px solid var(--line);border-radius:10px;padding:14px}}.card span{{color:var(--muted);display:block}}.card strong{{font-size:1.5rem}}
table{{border-collapse:collapse;width:100%;overflow-wrap:anywhere}}th,td{{text-align:left;border-bottom:1px solid var(--line);padding:9px;vertical-align:top}}th{{color:var(--muted);font-size:0.8rem;text-transform:uppercase}}code{{font-size:0.87rem;background:#edf2fa;padding:3px 5px;border-radius:4px}}footer{{color:var(--muted);margin:20px 0;font-size:0.875rem}}
@media(max-width:600px){{main{{padding:16px}}section{{padding:14px}}h1{{font-size:1.6rem}}td,th{{padding:6px;font-size:0.8rem}}}}
</style></head><body><main><header><h1>TraceGuard Lab</h1><p>Offline policy evaluation · evidence from synthetic or captured traces</p><span class="badge {tone}">{verdict}</span></header>
<div class="metrics">{cards}</div>{delta}
<section><h2>Findings by event</h2><table><thead><tr><th>Sequence</th><th>Severity</th><th>Rule</th><th>Evidence</th></tr></thead><tbody>{rows}</tbody></table></section>
<footer>Deterministic trace audit. This result is not a security certification or a measure of model intelligence. A passing trace may still be semantically incorrect.</footer></main></body></html>"""
