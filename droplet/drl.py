"""Drools DRL import (practical subset) -> Droplet JSON rules.
Supports: rule "name" salience N when $x: Type(field op value, ...) then
  $x.setField(value); insert/flag patterns: $x.setFlag(true); end"""
import re

def _val(raw):
    raw = raw.strip().strip('"').strip("'")
    for cast in (int, float):
        try: return cast(raw)
        except ValueError: pass
    return {"true": True, "false": False}.get(raw.lower(), raw)

def parse_drl(text):
    rules = []
    for m in re.finditer(r'rule\s+"([^"]+)"(.*?)\bwhen\b(.*?)\bthen\b(.*?)\bend\b',
                         text, re.S | re.I):
        name, attrs, when, then = m.groups()
        sal = re.search(r"salience\s+(-?\d+)", attrs)
        conds, varmap = [], {}
        for vm in re.finditer(r"\$(\w+)\s*:\s*(\w+)\s*\(([^)]*)\)", when):
            var, typ, body = vm.groups()
            varmap[var] = typ.lower()
            for part in body.split(","):
                cm = re.match(r"\s*(\w+)\s*(==|!=|>=|<=|>|<)\s*(.+?)\s*$", part)
                if cm:
                    f, op, v = cm.groups()
                    conds.append({"field": f"{typ.lower()}.{f}", "op": op, "value": _val(v)})
        actions = []
        for am in re.finditer(r"\$(\w+)\.set(\w+)\(([^)]*)\)", then):
            var, field, v = am.groups()
            path = f"{varmap.get(var, var)}.{field[0].lower() + field[1:]}"
            val = _val(v)
            actions.append({"flag": path} if val is True else {"set": path, "value": val})
        rules.append({"name": name, "salience": int(sal.group(1)) if sal else 0,
                      "enabled": True,
                      "when": conds[0] if len(conds) == 1 else {"all": conds},
                      "then": actions})
    return rules
