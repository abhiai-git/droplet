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
