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
