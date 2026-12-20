import sys, unittest
sys.path.insert(0, ".")
from droplet.engine import evaluate, eval_condition
from droplet.server import hash_pw, check_pw

RULES = [
    {"name": "a", "salience": 10, "when": {"field": "x", "op": ">", "value": 5},
     "then": [{"set": "tier", "value": "gold"}]},
    {"name": "b", "salience": 1, "when": {"field": "tier", "op": "==", "value": "gold"},
     "then": [{"set": "ship", "value": 0}, {"add": "points", "value": 50}]},
    {"name": "off", "enabled": False, "when": {"field": "x", "op": "exists"}, "then": [{"flag": "bad"}]},
]

class T(unittest.TestCase):
    def test_forward_chaining(self):
        out = evaluate(RULES, {"x": 9})
        self.assertEqual(out["fired"], ["a", "b"])
        self.assertEqual(out["result"]["ship"], 0)
        self.assertEqual(out["result"]["points"], 50)
        self.assertNotIn("bad", out["result"])
    def test_no_match(self):
        self.assertEqual(evaluate(RULES, {"x": 1})["fired"], [])
    def test_nested_logic(self):
        c = {"all": [{"field": "a.b", "op": "between", "value": [1, 10]},
                     {"not": {"field": "a.c", "op": "in", "value": ["x"]}}]}
        self.assertTrue(eval_condition(c, {"a": {"b": 5, "c": "y"}}))
        self.assertFalse(eval_condition(c, {"a": {"b": 50, "c": "y"}}))
    def test_password_hash(self):
        h = hash_pw("correct horse battery")
        self.assertTrue(check_pw("correct horse battery", h))
        self.assertFalse(check_pw("wrong", h))

if __name__ == "__main__":
    unittest.main()

from droplet.dmn import evaluate_table
from droplet.drl import parse_drl
from droplet import sso
import os

class T2(unittest.TestCase):
    def test_dmn_first_and_unique(self):
        t = {"name":"d","hit_policy":"FIRST","inputs":["order.total","customer.tier"],
             "rows":[{"when":[">1000","gold"],"then":{"discount":15}},
                     {"when":["-","-"],"then":{"discount":0}}]}
        self.assertEqual(evaluate_table(t,{"order":{"total":2000},"customer":{"tier":"gold"}})["outputs"]["discount"],15)
        t["hit_policy"]="UNIQUE"
        self.assertIn("error", evaluate_table(t,{"order":{"total":2000},"customer":{"tier":"gold"}}))
    def test_drl_import(self):
        rules = parse_drl('rule "big" salience 10 when $o: Order(total > 1000, status == "new") then $o.setTier("gold"); $o.setReview(true); end')
        self.assertEqual(rules[0]["name"],"big"); self.assertEqual(rules[0]["salience"],10)
        out = evaluate(rules, {"order":{"total":2000,"status":"new"}})
        self.assertEqual(out["result"]["order"]["tier"],"gold")
        self.assertTrue(out["result"]["order"]["review"])
    def test_sso_role_mapping(self):
        cfg = {"role":"viewer","admin_group":"droplet-admins"}
        self.assertEqual(sso.role_for(cfg,{"groups":["droplet-admins"]}),"admin")
        self.assertEqual(sso.role_for(cfg,{"groups":[]}),"viewer")
        os.environ.pop("DROPLET_OIDC_ISSUER",None)
        self.assertIsNone(sso.config())

from droplet.cep import Window
from droplet.insights import explain, simulate, draft_rule
from droplet import totp as totp_mod

class T3(unittest.TestCase):
    def test_cep_window(self):
        w = Window(seconds=60); w.add({"v":10}, ts=1000); w.add({"v":20}, ts=1030)
        a = w.aggregate("v", now=1050)
        self.assertEqual((a["count"], a["sum"], a["avg"]), (2, 30, 15))
        self.assertEqual(w.aggregate("v", now=2000)["count"], 0)
    def test_explain_simulate(self):
        self.assertEqual(explain(RULES, {"x":9})["fired"], ["a","b"])
        s = simulate(RULES, [{"x":9},{"x":1}])
        self.assertEqual(s["fired_counts"]["a"], 1); self.assertIn("off", s["never_fired"])
    def test_nl_draft(self):
        r = draft_rule("when order.total > 1000 set order.tier to gold")
        self.assertEqual(r["when"]["value"], 1000); self.assertEqual(r["then"][0]["value"], "gold")
    def test_totp(self):
        secret = totp_mod.new_secret()
        self.assertTrue(totp_mod.verify(secret, totp_mod.code(secret)))
        self.assertFalse(totp_mod.verify(secret, "000000") and totp_mod.code(secret) != "000000")

from droplet.policy import evaluate_policy
class T4(unittest.TestCase):
    def test_if_elif_else(self):
        pol={"name":"order-approval","branches":[
          {"when":{"field":"order.total","op":">","value":5000},"then":[{"set":"order.status","value":"manual-review"}]},
          {"when":{"field":"order.total","op":">","value":1000},"then":[{"set":"order.status","value":"manager-approve"}]}],
          "else":[{"set":"order.status","value":"auto-approve"}]}
        self.assertEqual(evaluate_policy(pol,{"order":{"total":6000}})["branch"],"if")
        self.assertEqual(evaluate_policy(pol,{"order":{"total":2000}})["result"]["order"]["status"],"manager-approve")
        self.assertEqual(evaluate_policy(pol,{"order":{"total":50}})["branch"],"else")

from droplet.rbac import can
class T5(unittest.TestCase):
    def test_granular_rbac(self):
        self.assertTrue(can("viewer", "evaluate"))
        self.assertFalse(can("viewer", "rules:write"))
        self.assertTrue(can("editor", "rules:write"))
        self.assertFalse(can("editor", "users:manage"))
        self.assertTrue(can("auditor", "audit:read", {"auditor": ["audit:read"]}))
        self.assertFalse(can("auditor", "rules:write", {"auditor": ["audit:read"]}))
