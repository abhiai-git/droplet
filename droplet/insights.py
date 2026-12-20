"""Simulation/backtesting, explain traces, NL rule drafting."""
import re
from .engine import evaluate, eval_condition

def explain(rules, fact):
    trace = []
    for r in sorted([x for x in rules if x.get("enabled", True)],
                    key=lambda x: -x.get("salience", 0)):
        trace.append({"rule": r["name"], "salience": r.get("salience", 0),
                      "matched_initially": eval_condition(r["when"], fact)})
    out = evaluate(rules, fact)
    return {**out, "trace": trace}

def simulate(rules, facts):
    fired_counts, results = {}, []
    for f in facts:
        out = evaluate(rules, f); results.append(out)
        for name in out["fired"]:
            fired_counts[name] = fired_counts.get(name, 0) + 1
    never = [r["name"] for r in rules if r["name"] not in fired_counts]
    return {"total": len(facts), "fired_counts": fired_counts,
            "never_fired": never, "results": results}

def draft_rule(text):
    """'when order.total > 1000 set order.tier to gold' -> rule JSON."""
    m = re.search(r"when\s+([\w.]+)\s*(>=|<=|!=|==|>|<)\s*([\w.\-]+)\s+"
                  r"(?:then\s+)?set\s+([\w.]+)\s+(?:to\s+)?([\w.\-]+)", text, re.I)
    if not m: return {"error": "try: when order.total > 1000 set order.tier to gold"}
    f, op, v, af, av = m.groups()
    def coerce(x):
        try: return float(x) if "." in x else int(x)
        except ValueError: return x
    name = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:40] or "draft-rule"
    return {"name": name, "salience": 0, "enabled": True,
            "when": {"field": f, "op": op, "value": coerce(v)},
            "then": [{"set": af, "value": coerce(av)}]}
