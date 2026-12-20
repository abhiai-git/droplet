"""Droplet rule engine: Drools-style facts -> rules -> actions, zero deps."""
import operator

OPS = {"==": operator.eq, "!=": operator.ne, ">": operator.gt, ">=": operator.ge,
       "<": operator.lt, "<=": operator.le}

def _get(fact, path):
    cur = fact
    for part in str(path).split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur

def _set(fact, path, value):
    parts = str(path).split("."); cur = fact
    for p in parts[:-1]:
        cur = cur.setdefault(p, {})
    cur[parts[-1]] = value

def eval_condition(cond, fact):
    if "all" in cond:
        return all(eval_condition(c, fact) for c in cond["all"])
    if "any" in cond:
        return any(eval_condition(c, fact) for c in cond["any"])
    if "not" in cond:
        return not eval_condition(cond["not"], fact)
    left, op, right = _get(fact, cond["field"]), cond["op"], cond.get("value")
    if op == "exists": return left is not None
    if op == "in": return left in (right or [])
    if op == "not_in": return left not in (right or [])
    if op == "contains": return right in left if left is not None else False
    if op == "between": return left is not None and right[0] <= left <= right[1]
    if left is None: return False
    try: return bool(OPS[op](left, right))
    except TypeError: return False

def evaluate(rules, fact, max_fires=1000):
    """Forward-chaining: fire highest-salience matching rule, repeat until none.
    Rules: {name, salience, when, then:[{set|flag|add, value}], enabled}"""
    working = dict(fact); fired = []; fired_once = set()
    active = sorted((r for r in rules if r.get("enabled", True)),
                    key=lambda r: -r.get("salience", 0))
    for _ in range(max_fires):
        rule = next((r for r in active if r["name"] not in fired_once
                     and eval_condition(r["when"], working)), None)
        if rule is None: break
        fired_once.add(rule["name"]); fired.append(rule["name"])
        for act in rule.get("then", []):
            if "set" in act: _set(working, act["set"], act.get("value"))
            elif "flag" in act: _set(working, act["flag"], True)
            elif "add" in act:
                cur = _get(working, act["add"]) or 0
                _set(working, act["add"], cur + act.get("value", 0))
    return {"result": working, "fired": fired}

# --- Compiled agenda (RETE-lite): conditions compiled to closures, rules indexed
# by required top-level fields so irrelevant rules are never tested. ---
import copy as _copy

def _compile(cond):
    if "all" in cond:
        fs = [_compile(c) for c in cond["all"]]
        return lambda f: all(g(f) for g in fs)
    if "any" in cond:
        fs = [_compile(c) for c in cond["any"]]
        return lambda f: any(g(f) for g in fs)
    if "not" in cond:
        g = _compile(cond["not"]); return lambda f: not g(f)
    field, op, right = cond["field"], cond["op"], cond.get("value")
    if op in OPS:
        fn = OPS[op]
        return lambda f: (v := _get(f, field)) is not None and _safe(fn, v, right)
    return lambda f: eval_condition(cond, f)

def _safe(fn, a, b):
    try: return bool(fn(a, b))
    except TypeError: return False

def _required_fields(cond, acc=None):
    acc = set() if acc is None else acc
    if "all" in cond:
        for c in cond["all"]: _required_fields(c, acc)
    elif "field" in cond and cond["op"] != "exists":
        acc.add(str(cond["field"]).split(".")[0])
    return acc

class CompiledRules:
    """Compile once, evaluate many. Agenda = salience order, each rule fires once."""
    def __init__(self, rules):
        self.rules = sorted((r for r in rules if r.get("enabled", True)),
                            key=lambda r: -r.get("salience", 0))
        self.compiled = [(_compile(r["when"]), _required_fields(r["when"]), r) for r in self.rules]
    def evaluate(self, fact, max_fires=1000):
        working = _copy.deepcopy(fact); fired = []; done = set()
        # incremental agenda: only retest rules touching changed fields
        matched = {r["name"] for fn, req, r in self.compiled
                   if (not req or req.issubset(working.keys())) and fn(working)}
        for _ in range(max_fires):
            hit = next((r for _, _, r in self.compiled
                        if r["name"] in matched and r["name"] not in done), None)
            if hit is None: break
            done.add(hit["name"]); fired.append(hit["name"]); changed = set()
            for act in hit.get("then", []):
                key = act.get("set") or act.get("flag") or act.get("add")
                if "set" in act: _set(working, act["set"], act.get("value"))
                elif "flag" in act: _set(working, act["flag"], True)
                elif "add" in act: _set(working, act["add"], (_get(working, act["add"]) or 0) + act.get("value", 0))
                if key: changed.add(str(key).split(".")[0])
            for fn, req, r in self.compiled:
                if r["name"] in done: continue
                if req and not (req & changed): continue
                if (not req or req.issubset(working.keys())) and fn(working):
                    matched.add(r["name"])
                else:
                    matched.discard(r["name"])
        return {"result": working, "fired": fired}
