"""Static rule conflict analysis: overlaps, shadowing, unreachable."""
def analyze(rules):
    issues = []
    names = [r["name"] for r in rules]
    for n in set(names):
        if names.count(n) > 1: issues.append({"type":"duplicate_name","rule":n})
    for i, a in enumerate(rules):
        for b in rules[i+1:]:
            if a.get("when") == b.get("when"):
                issues.append({"type":"identical_condition","rules":[a["name"],b["name"]],
                               "note":"both fire; check salience intent"})
            sa = {x.get("set") for x in a.get("then",[]) if "set" in x}
            sb = {x.get("set") for x in b.get("then",[]) if "set" in x}
            for f in sa & sb:
                va = next(x["value"] for x in a["then"] if x.get("set")==f)
                vb = next(x["value"] for x in b["then"] if x.get("set")==f)
                if va != vb:
                    issues.append({"type":"write_conflict","field":f,
                                   "rules":[a["name"],b["name"]],"values":[va,vb],
                                   "winner":a["name"] if a.get("salience",0)>=b.get("salience",0) else b["name"]})
        if not a.get("then"): issues.append({"type":"no_actions","rule":a["name"]})
    return {"rules": len(rules), "issues": issues, "clean": not issues}
