"""Policies: stored if / elif / else chains.
Policy: {name, branches:[{when:{...}, then:[actions]}, ...], else:[actions]}"""
from .engine import eval_condition, _set, _get

def _apply(actions, working):
    for act in actions or []:
        if "set" in act: _set(working, act["set"], act.get("value"))
        elif "flag" in act: _set(working, act["flag"], True)
        elif "add" in act:
            _set(working, act["add"], (_get(working, act["add"]) or 0) + act.get("value", 0))

def evaluate_policy(policy, fact):
    working = dict(fact)
    for i, branch in enumerate(policy.get("branches", [])):
        if eval_condition(branch["when"], working):
            _apply(branch.get("then"), working)
            return {"result": working, "policy": policy["name"],
                    "branch": "if" if i == 0 else f"elif[{i}]"}
    _apply(policy.get("else"), working)
    return {"result": working, "policy": policy["name"], "branch": "else"}
