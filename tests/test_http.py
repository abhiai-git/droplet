"""End-to-end HTTP tests: every action the web UI can trigger.

Spawns the real server on a scratch DB and drives it the way
static/index.html does (login cookie + CSRF header).
"""
import http.cookiejar, json, os, re, subprocess, sys, tempfile, time
import unittest, urllib.request, urllib.error
from pathlib import Path

ROOT = Path(__file__).parent.parent
PORT = 18099
BASE = f"http://127.0.0.1:{PORT}"


class Client:
    def __init__(self):
        self.cj = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cj))
        self.csrf = ""

    def req(self, method, path, data=None):
        r = urllib.request.Request(
            BASE + path, method=method,
            data=json.dumps(data).encode() if data is not None else None,
            headers={"Content-Type": "application/json", "X-CSRF": self.csrf})
        try:
            with self.op.open(r, timeout=10) as x:
                body = x.read()
                return x.status, body
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def json(self, method, path, data=None):
        code, body = self.req(method, path, data)
        return code, json.loads(body or b"{}")


class HttpUi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        env = {**os.environ, "PORT": str(PORT),
               "DROPLET_DB": os.path.join(cls.tmp, "t.db"),
               "DROPLET_ADMIN_PASSWORD": "test-password-123"}
        cls.proc = subprocess.Popen(
            [sys.executable, "-m", "droplet.server"], cwd=ROOT, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for _ in range(50):
            try:
                urllib.request.urlopen(BASE + "/api/health", timeout=2)
                break
            except Exception:
                time.sleep(0.2)
        else:
            raise RuntimeError("server did not start: " +
                               cls.proc.stdout.read()[:2000])
        cls.c = Client()
        code, d = cls.c.json("POST", "/api/login",
                             {"username": "admin",
                              "password": "test-password-123"})
        assert code == 200, d
        cls.c.csrf = d["csrf"]

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        out = cls.proc.stdout.read()
        assert "Traceback" not in out, out[-3000:]

    def test_static_and_docs(self):
        for path in ["/", "/logo.png", "/docs/FAQ.md", "/docs/API.md"]:
            code, body = self.c.req("GET", path)
            self.assertEqual(code, 200, path)
            self.assertTrue(body, path)

    def test_rules_list_and_query(self):
        # Regression: GET /api/rules used to drop the connection
        # (UnboundLocalError: parse_qs shadowed by a local import).
        code, rules = self.c.json("GET", "/api/rules")
        self.assertEqual(code, 200)
        self.assertTrue({"high-value-order", "gold-free-shipping",
                         "fraud-watch"} <= {r["name"] for r in rules})
        code, rules = self.c.json("GET", "/api/rules?q=fraud&limit=10")
        self.assertEqual(code, 200)
        self.assertEqual([r["name"] for r in rules], ["fraud-watch"])

    def test_me_restores_session(self):
        code, me = self.c.json("GET", "/api/me")
        self.assertEqual(code, 200)
        self.assertEqual(me["username"], "admin")
        self.assertTrue(me["csrf"])

    def test_chat_paths(self):
        for msg, needle in [
                ("list rules", "high-value-order"),
                ("list policies", "order-approval"),
                ('{"order":{"total":6000},"customer":{"age_days":5}}',
                 "fraud-watch"),
                ("when order.total > 1000 set order.tier to gold",
                 "Drafted")]:
            code, d = self.c.json("POST", "/api/chat", {"message": msg})
            self.assertEqual(code, 200, msg)
            self.assertIn(needle, d["reply"] + json.dumps(d), msg)

    def test_evaluate_explain_dmn_policy_tests(self):
        fact = {"order": {"total": 6000}, "customer": {"age_days": 5}}
        code, d = self.c.json("POST", "/api/evaluate", {"fact": fact})
        self.assertEqual(d["result"]["order"]["tier"], "gold")
        code, d = self.c.json("POST", "/api/explain", {"fact": fact})
        self.assertTrue(d["trace"])
        table = {"name": "tier", "hit_policy": "FIRST",
                 "inputs": ["order.total"], "outputs": ["order.tier"],
                 "rows": [{"when": [">1000"],
                           "then": {"order.tier": "gold"}}]}
        code, d = self.c.json("POST", "/api/dmn/evaluate",
                              {"table": table, "fact": fact})
        self.assertEqual(d["outputs"]["order.tier"], "gold")
        code, d = self.c.json("POST", "/api/tests/run", {"cases": [
            {"name": "big", "fact": fact,
             "expect_fired": ["fraud-watch", "high-value-order",
                              "gold-free-shipping"],
             "expect": {"order.tier": "gold"}}]})
        self.assertEqual(d["passed"], 1, d)

    def test_rule_lifecycle(self):
        rule = {"name": "my-rule", "salience": 0, "enabled": True,
                "when": {"field": "order.total", "op": ">", "value": 100},
                "then": [{"flag": "order.big"}]}
        code, d = self.c.json("POST", "/api/rules", {"rule": rule})
        self.assertEqual((code, d["version"]), (200, 1))
        rule["when"]["value"] = 200
        code, d = self.c.json("POST", "/api/rules", {"rule": rule})
        self.assertEqual(d["version"], 2)
        code, d = self.c.json("GET", "/api/rules/my-rule/versions")
        self.assertEqual(d["current_version"], 2)
        self.assertEqual(len(d["history"]), 1)
        code, d = self.c.json("POST", "/api/rules/my-rule/rollback",
                              {"version": 1})
        self.assertEqual(code, 200, d)
        code, d = self.c.json("POST", "/api/rules/my-rule/status",
                              {"status": "inactive"})
        self.assertEqual(d["status"], "inactive")
        code, d = self.c.json("DELETE", "/api/rules/my-rule")
        self.assertEqual(code, 200, d)

    def test_approval_maker_checker(self):
        code, d = self.c.json("POST", "/api/approvals", {"rule": {
            "name": "appr-rule",
            "when": {"field": "x", "op": ">", "value": 1},
            "then": [{"flag": "y"}]}})
        self.assertEqual(code, 201, d)
        aid = d["approval_id"]
        # Self-approval must be refused, not silently succeed.
        code, d = self.c.json("POST", f"/api/approvals/{aid}",
                              {"decision": "approve"})
        self.assertIn(code, (400, 403), d)
        self.c.json("POST", "/api/users",
                    {"username": "editor1",
                     "password": "editor-password", "role": "admin"})
        other = Client()
        code, d = other.json("POST", "/api/login",
                             {"username": "editor1",
                              "password": "editor-password"})
        other.csrf = d["csrf"]
        code, d = other.json("POST", f"/api/approvals/{aid}",
                             {"decision": "approve"})
        self.assertEqual(code, 200, d)
        code, rows = self.c.json("GET", "/api/approvals")
        self.assertEqual(rows[0]["status"], "approved")

    def test_admin_surfaces(self):
        for path in ["/api/dashboard", "/api/metrics", "/api/roles",
                     "/api/settings", "/api/users", "/api/groups",
                     "/api/policies", "/api/approvals"]:
            code, _ = self.c.json("GET", path)
            self.assertEqual(code, 200, path)
        code, _ = self.c.json("POST", "/api/roles",
                              {"name": "auditor",
                               "permissions": ["rules:read"]})
        self.assertEqual(code, 200)
        code, _ = self.c.json("POST", "/api/groups",
                              {"name": "team", "role": "editor",
                               "members": ["editor1"]})
        self.assertEqual(code, 200)
        code, _ = self.c.json("POST", "/api/settings",
                              {"workspace_name": "Droplet"})
        self.assertEqual(code, 200)
        code, d = self.c.json("POST", "/api/api-keys",
                              {"name": "k1", "role": "viewer"})
        self.assertEqual(code, 201)
        self.assertTrue(d["api_key"].startswith("drop_"))
        code, d = self.c.json("POST", "/api/policies", {"policy": {
            "name": "order-approval", "branches": [],
            "else": [{"set": "order.status", "value": "auto"}]}})
        self.assertEqual(code, 200, d)

    def test_errors_are_json_not_dropped(self):
        code, d = self.c.json("GET", "/api/nope")
        self.assertEqual(code, 404)
        self.assertIn("error", d)
        code, d = self.c.json("POST", "/api/rules", {"rule": {}})
        self.assertIn(code, (400, 500))
        self.assertIn("error", d)

    def test_ui_wiring(self):
        html = (ROOT / "static" / "index.html").read_text()
        script = re.search(r"<script>(.*)</script>", html, re.S).group(1)
        # Every onclick handler must be defined.
        handlers = set(re.findall(r'onclick="([A-Za-z_]+)\(', html))
        defined = set(re.findall(r'(?:async )?function ([A-Za-z_]+)\(',
                                 script))
        self.assertEqual(handlers - defined, set())
        # No handler may shadow a module-level import name in server.py
        # (the parse_qs bug class): check local imports inside handlers.
        server = (ROOT / "droplet" / "server.py").read_text()
        self.assertNotRegex(server, r'\n {8,}from urllib\.parse import')


if __name__ == "__main__":
    unittest.main()
