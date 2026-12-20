"""DMN-style decision tables: inputs, rows, hit policies FIRST/UNIQUE/COLLECT."""
from .engine import eval_condition

def _cell(cond, value):
    """Cell: '-' any, '>100', '>=x', '<x', 'a..b', 'in:a,b', or literal."""
    if cond in ("-", "", None): return True
    s = str(cond).strip()
    if s.startswith("in:"): return str(value) in [x.strip() for x in s[3:].split(",")]
    if ".." in s and not s.startswith((">", "<")):
        lo, hi = s.split("..", 1)
        try: return float(lo) <= float(value) <= float(hi)
        except (TypeError, ValueError): return False
    for op in (">=", "<=", "!=", ">", "<"):
        if s.startswith(op):
            raw = s[len(op):].strip()
            try: raw = float(raw)
            except ValueError: pass
            return eval_condition({"field": "v", "op": op, "value": raw}, {"v": value})
    try: return float(s) == float(value)
    except (TypeError, ValueError): return str(s) == str(value)

def evaluate_table(table, fact):
    """table: {name, hit_policy, inputs:[field...], outputs:[name...],
               rows:[{when:[cell...], then:{output:value}}]}"""
    from .engine import _get
    values = [_get(fact, f) for f in table["inputs"]]
    hits = [r for r in table["rows"]
            if all(_cell(c, v) for c, v in zip(r["when"], values))]
    policy = table.get("hit_policy", "FIRST").upper()
    if policy == "UNIQUE" and len(hits) > 1:
        return {"error": "UNIQUE hit policy violated", "matches": len(hits)}
    if policy == "COLLECT":
        return {"outputs": [h["then"] for h in hits], "matches": len(hits)}
    return {"outputs": hits[0]["then"] if hits else {}, "matches": len(hits)}
