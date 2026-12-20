"""Custom field mapping: translate source payloads to canonical fields per rule/policy.
Mapping: {"order_total": "order.total", "cust.vipFlag": "customer.vip"}
Transforms: {"order.total": {"type":"number"}, "customer.vip": {"type":"bool"},
             "order.tier": {"type":"upper"}, "amount": {"type":"scale","factor":0.01}}"""
from .engine import _get, _set

def apply_mapping(fact, mapping, transforms=None):
    if not mapping:
        return fact
    out = {}
    for src, dst in mapping.items():
        v = _get(fact, src)
        if v is not None:
            _set(out, dst, v)
    for field, t in (transforms or {}).items():
        v = _get(out, field)
        if v is None: continue
        kind = t.get("type")
        try:
            if kind == "number": v = float(v)
            elif kind == "int": v = int(float(v))
            elif kind == "bool": v = v in (True, 1, "true", "True", "Y", "yes")
            elif kind == "upper": v = str(v).upper()
            elif kind == "lower": v = str(v).lower()
            elif kind == "scale": v = float(v) * t.get("factor", 1)
            elif kind == "default" and v is None: v = t.get("value")
        except (TypeError, ValueError):
            continue
        _set(out, field, v)
    # pass through unmapped fields too
    for k, v in fact.items():
        out.setdefault(k, v)
    return out
