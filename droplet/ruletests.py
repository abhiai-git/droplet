"""Rule regression test suites: stored cases, run on demand / before approval."""
from .engine import evaluate

def run_suite(rules, cases):
    results = []
    for case in cases:
        out = evaluate(rules, case["fact"])
        ok_fired = sorted(out["fired"]) == sorted(case.get("expect_fired", []))
        ok_fields = all(_get(out["result"], k) == v for k, v in case.get("expect", {}).items())
        results.append({"name": case.get("name", "case"), "passed": ok_fired and ok_fields,
                        "fired": out["fired"], "expected_fired": case.get("expect_fired", [])})
    return {"passed": sum(r["passed"] for r in results), "total": len(results), "results": results}

def _get(obj, path):
    for part in path.split("."):
        if not isinstance(obj, dict) or part not in obj: return None
        obj = obj[part]
    return obj
