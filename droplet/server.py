"""Droplet server: auth, RBAC, audit, versioning, API keys, rate limits.
Stdlib only. Run: python3 -m droplet.server  (env: PORT, DROPLET_DB,
DROPLET_ADMIN_USER, DROPLET_ADMIN_PASSWORD)"""
import hashlib, hmac, json, os, secrets, sqlite3, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from .engine import evaluate, CompiledRules
from .llm import llm_draft, llm_status
from .ruletests import run_suite
from .analysis import analyze
from .mapping import apply_mapping
from .dmn import evaluate_table
from .drl import parse_drl
from . import sso, cep, totp
from .insights import explain, simulate, draft_rule
from .policy import evaluate_policy
from .rbac import can, PERMISSIONS, BUILTIN, LEGACY
import urllib.request, ipaddress, socket
from urllib.parse import urlparse, parse_qs

DB = os.environ.get("DROPLET_DB", "droplet.db")
STATIC = Path(__file__).parent.parent / "static"
ROLES = {"viewer": 1, "editor": 2, "admin": 3}
_hits = {}

class _PGRow(dict):
    def __getitem__(self, k):
        return list(self.values())[k] if isinstance(k, int) else super().__getitem__(k)
class _PGCursor:
    def __init__(self, cur): self.cur = cur
    def fetchone(self):
        r = self.cur.fetchone(); return _PGRow(r) if r else None
    def fetchall(self): return [_PGRow(r) for r in self.cur.fetchall()]
class _PG:
    """Postgres adapter (DATABASE_URL=postgres://...) — same SQL surface as sqlite path."""
    def __init__(self, url):
        import psycopg
        from psycopg.rows import dict_row
        self.conn = psycopg.connect(url, row_factory=dict_row, autocommit=False)
    def execute(self, sql, params=()):
        if sql.strip().upper().startswith("PRAGMA"):
            # emulate table_info with column names in position 1
            tbl = sql.split("(")[1].split(")")[0]
            cur = self.conn.cursor()
            cur.execute("SELECT column_name FROM information_schema.columns WHERE table_name=%s", (tbl,))
            rows = [(0, r["column_name"]) for r in cur.fetchall()]
            class C:
                def fetchall(self): return rows
                def fetchone(self): return rows[0] if rows else None
            return C()
        sql = sql.replace("INTEGER PRIMARY KEY", "SERIAL PRIMARY KEY").replace("?", "%s")
        cur = self.conn.cursor(); cur.execute(sql, params); return _PGCursor(cur)
    def executescript(self, script):
        for stmt in script.split(";"):
            if stmt.strip(): self.execute(stmt)
    def commit(self): self.conn.commit()
    def close(self): self.conn.close()

def db():
    url = os.environ.get("DATABASE_URL", "")
    if url.startswith(("postgres://", "postgresql://")):
        c = _PG(url)
    else:
        c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
    cols = [r[1] for r in c.execute("PRAGMA table_info(rules)")]
    if cols and "status" not in cols:
        c.execute("ALTER TABLE rules ADD COLUMN status TEXT DEFAULT 'active'")
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE,
      pw TEXT, role TEXT, created REAL);
    CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INT,
      csrf TEXT, expires REAL);
    CREATE TABLE IF NOT EXISTS rules(id INTEGER PRIMARY KEY, name TEXT UNIQUE,
      body TEXT, version INT, updated_by TEXT, updated REAL, status TEXT DEFAULT 'active');
    CREATE TABLE IF NOT EXISTS rule_history(id INTEGER PRIMARY KEY, rule_id INT,
      version INT, body TEXT, changed_by TEXT, changed REAL);
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts REAL, actor TEXT,
      action TEXT, detail TEXT);
    CREATE TABLE IF NOT EXISTS api_keys(id INTEGER PRIMARY KEY, name TEXT,
      key_hash TEXT, role TEXT, created REAL);
    CREATE TABLE IF NOT EXISTS dmn_tables(id INTEGER PRIMARY KEY, name TEXT UNIQUE, body TEXT, updated REAL);
    CREATE TABLE IF NOT EXISTS eval_history(id INTEGER PRIMARY KEY, ts REAL, actor TEXT, fired TEXT, ms REAL);
    CREATE TABLE IF NOT EXISTS workspaces(id INTEGER PRIMARY KEY, name TEXT UNIQUE, created REAL);
    CREATE TABLE IF NOT EXISTS roles(name TEXT PRIMARY KEY, permissions TEXT);
    CREATE TABLE IF NOT EXISTS approvals(id INTEGER PRIMARY KEY, rule TEXT, body TEXT, requested_by TEXT, status TEXT, created REAL, decided_by TEXT);
    CREATE TABLE IF NOT EXISTS policies(id INTEGER PRIMARY KEY, name TEXT UNIQUE, body TEXT, version INT, updated REAL);
    CREATE TABLE IF NOT EXISTS mappings(name TEXT PRIMARY KEY, mapping TEXT, transforms TEXT);
    CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
    CREATE TABLE IF NOT EXISTS groups(name TEXT PRIMARY KEY, role TEXT, members TEXT);
    CREATE TABLE IF NOT EXISTS test_suites(id INTEGER PRIMARY KEY, name TEXT UNIQUE, cases TEXT, updated REAL);
    CREATE TABLE IF NOT EXISTS webhooks(id INTEGER PRIMARY KEY, url TEXT, rule TEXT, created REAL);""")
    for col, ddl in [("env","ALTER TABLE rules ADD COLUMN env TEXT DEFAULT 'prod'"),
                     ("workspace","ALTER TABLE rules ADD COLUMN workspace TEXT DEFAULT 'default'"),
                     ("totp","ALTER TABLE users ADD COLUMN totp TEXT"),
                     ("totp_on","ALTER TABLE users ADD COLUMN totp_on INT DEFAULT 0"),
                     ("approvals_needed","ALTER TABLE approvals ADD COLUMN approvals_needed INT DEFAULT 1"),
                     ("approved_by","ALTER TABLE approvals ADD COLUMN approved_by TEXT DEFAULT ''")]:
        tbl = "users" if col.startswith("totp") else "approvals" if col in ("approvals_needed","approved_by") else "rules"
        cols = [r[1] for r in c.execute(f"PRAGMA table_info({tbl})")]
        if col not in cols: c.execute(ddl)
    return c

def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    return salt + "$" + hashlib.pbkdf2_hmac("sha256", pw.encode(),
                                            bytes.fromhex(salt), 600_000).hex()

def check_pw(pw, stored):
    return hmac.compare_digest(hash_pw(pw, stored.split("$")[0]), stored)

def audit(c, actor, action, detail=""):
    prev = c.execute("SELECT detail FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = prev["detail"].rsplit("|h:", 1)[-1] if prev and "|h:" in prev["detail"] else "genesis"
    ts = time.time()
    h = hashlib.sha256(f"{prev_hash}|{ts}|{actor}|{action}|{detail}".encode()).hexdigest()[:16]
    c.execute("INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,?,?)",
              (ts, actor, action, detail[:460] + "|h:" + h))

def seed():
    c = db()
    if not c.execute("SELECT 1 FROM users").fetchone():
        u = os.environ.get("DROPLET_ADMIN_USER", "admin")
        p = os.environ.get("DROPLET_ADMIN_PASSWORD") or secrets.token_urlsafe(12)
        c.execute("INSERT INTO users(username,pw,role,created) VALUES(?,?,?,?)",
                  (u, hash_pw(p), "admin", time.time()))
        print(f"[droplet] admin user '{u}' password: {p}  (set DROPLET_ADMIN_PASSWORD to choose)")
    if not c.execute("SELECT 1 FROM rules").fetchone():
        demo = [
            {"name": "high-value-order", "salience": 10, "enabled": True,
             "when": {"field": "order.total", "op": ">", "value": 1000},
             "then": [{"set": "order.tier", "value": "gold"}, {"flag": "order.review"}]},
            {"name": "gold-free-shipping", "salience": 5, "enabled": True,
             "when": {"field": "order.tier", "op": "==", "value": "gold"},
             "then": [{"set": "order.shipping", "value": 0}]},
            {"name": "fraud-watch", "salience": 20, "enabled": True,
             "when": {"all": [{"field": "order.total", "op": ">", "value": 5000},
                              {"field": "customer.age_days", "op": "<", "value": 30}]},
             "then": [{"set": "order.status", "value": "hold"}]}]
        for r in demo:
            c.execute("INSERT INTO rules(name,body,version,updated_by,updated) VALUES(?,?,1,'seed',?)",
                      (r["name"], json.dumps(r), time.time()))
    if not c.execute("SELECT 1 FROM policies").fetchone():
        pol = {"name":"order-approval","branches":[
          {"when":{"field":"order.total","op":">","value":5000},"then":[{"set":"order.status","value":"manual-review"}]},
          {"when":{"field":"order.total","op":">","value":1000},"then":[{"set":"order.status","value":"manager-approve"}]}],
          "else":[{"set":"order.status","value":"auto-approve"}]}
        c.execute("INSERT INTO policies(name,body,version,updated) VALUES(?,?,1,?)",
                  (pol["name"], json.dumps(pol), time.time()))
    c.commit(); c.close()

def _fire_webhook(url, payload):
    try:
        host = urlparse(url).hostname or ""
        ip = ipaddress.ip_address(socket.gethostbyname(host))
        if ip.is_private or ip.is_loopback:
            if os.environ.get("DROPLET_ALLOW_PRIVATE_WEBHOOKS") != "1": return
        req = urllib.request.Request(url, data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=3).read()
    except Exception: pass

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_json(self, code, obj, extra=None):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in [("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
                     ("Referrer-Policy", "no-referrer"),
                     ("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'")]:
            self.send_header(k, v)
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 1_000_000: raise ValueError("too large")
        return json.loads(self.rfile.read(n) or b"{}")

    def rate_limited(self):
        now = time.time(); ip = self.client_address[0]
        _hits[ip] = [t for t in _hits.get(ip, []) if now - t < 60]
        _hits[ip].append(now)
        return len(_hits[ip]) > 300

    def auth(self, c):
        key = self.headers.get("X-API-Key")
        if key:
            row = c.execute("SELECT * FROM api_keys WHERE key_hash=?",
                            (hashlib.sha256(key.encode()).hexdigest(),)).fetchone()
            if row: return {"username": "api:" + row["name"], "role": row["role"]}, None
            return None, None
        cookie = dict(p.strip().split("=", 1) for p in
                      (self.headers.get("Cookie") or "").split(";") if "=" in p)
        tok = cookie.get("droplet_session", "")
        row = c.execute("""SELECT u.username,u.role,s.csrf FROM sessions s
            JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires>?""",
            (hashlib.sha256(tok.encode()).hexdigest(), time.time())).fetchone()
        return (dict(row), row["csrf"]) if row else (None, None)

    def require(self, c, role):
        user, csrf = self.auth(c)
        if not user: self.send_json(401, {"error": "unauthorized"}); return None
        custom = {r["name"]: json.loads(r["permissions"]) for r in c.execute("SELECT * FROM roles").fetchall()}
        if not can(user["role"], LEGACY.get(role, role), custom) and ROLES.get(user["role"],0) < ROLES[role]:
            self.send_json(403, {"error": "forbidden", "needs": LEGACY.get(role, role)}); return None
        if self.command != "GET" and csrf is not None and \
           not hmac.compare_digest(self.headers.get("X-CSRF", ""), csrf):
            self.send_json(403, {"error": "bad csrf"}); return None
        return user

    def do_GET(self):
        if self.rate_limited(): return self.send_json(429, {"error": "rate limited"})
        c = db()
        self.route = urlparse(self.path).path
        try:
            if self.route in ("/", "/index.html"):
                data = (STATIC / "index.html").read_bytes()
                self.send_response(200); self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("X-Frame-Options", "DENY"); self.end_headers()
                return self.wfile.write(data)
            if self.route in ("/docs/FAQ.md", "/docs/API.md"):
                data = (STATIC.parent / self.route.lstrip("/")).read_bytes()
                self.send_response(200); self.send_header("Content-Type", "text/markdown")
                self.send_header("Content-Length", str(len(data))); self.end_headers()
                return self.wfile.write(data)
            if self.route == "/logo.png":
                data = (STATIC / "logo.png").read_bytes()
                self.send_response(200); self.send_header("Content-Type", "image/png")
                self.send_header("Content-Length", str(len(data))); self.end_headers()
                return self.wfile.write(data)
            if self.route == "/api/health": return self.send_json(200, {"ok": True, "app": "droplet", "llm": llm_status()})
            if self.route == "/metrics":
                n = c.execute("SELECT COUNT(*) FROM eval_history").fetchone()[0]
                active = c.execute("SELECT COUNT(*) FROM rules WHERE status='active'").fetchone()[0]
                pend = c.execute("SELECT COUNT(*) FROM approvals WHERE status='pending'").fetchone()[0]
                body = (f"# TYPE droplet_evaluations_total counter\ndroplet_evaluations_total {n}\n"
                        f"# TYPE droplet_active_rules gauge\ndroplet_active_rules {active}\n"
                        f"# TYPE droplet_pending_approvals gauge\ndroplet_pending_approvals {pend}\n").encode()
                self.send_response(200); self.send_header("Content-Type","text/plain")
                self.send_header("Content-Length",str(len(body))); self.end_headers()
                return self.wfile.write(body)
            if self.route == "/api/analyze":
                if not self.require(c, "viewer"): return
                rules = [json.loads(r["body"]) for r in c.execute("SELECT body FROM rules WHERE status='active'").fetchall()]
                return self.send_json(200, analyze(rules))
            if self.route == "/api/audit/export":
                if not self.require(c, "admin"): return
                rows = c.execute("SELECT * FROM audit ORDER BY id").fetchall()
                return self.send_json(200, {"format":"ndjson-ready","events":[dict(r) for r in rows]})
            if self.route == "/api/mappings":
                if not self.require(c, "viewer"): return
                return self.send_json(200, [dict(r, mapping=json.loads(r["mapping"]), transforms=json.loads(r["transforms"] or "{}"))
                                            for r in c.execute("SELECT * FROM mappings").fetchall()])
            if self.route == "/api/settings":
                if not self.require(c, "admin"): return
                out = {}
                for r in c.execute("SELECT key,value FROM settings").fetchall():
                    out[r["key"]] = "••••" if r["key"].endswith("_secret") else json.loads(r["value"])
                out["_env_llm"] = llm_status()
                return self.send_json(200, out)
            if self.route == "/api/groups":
                if not self.require(c, "admin"): return
                return self.send_json(200, [dict(r, members=json.loads(r["members"] or "[]"))
                                            for r in c.execute("SELECT * FROM groups").fetchall()])
            if self.route == "/api/me":
                u, csrf = self.auth(c)
                if u: u = {**u, "csrf": csrf}
                return self.send_json(200 if u else 401, u or {"error": "unauthorized"})
            if self.route == "/api/rules":
                if not self.require(c, "viewer"): return
                q = parse_qs(urlparse(self.path).query)
                search = "%" + q.get("q", [""])[0] + "%"
                limit = min(int(q.get("limit", ["200"])[0]), 1000)
                offset = int(q.get("offset", ["0"])[0])
                rows = c.execute("SELECT id,name,body,version,updated_by,updated,status FROM rules WHERE name LIKE ? ORDER BY name LIMIT ? OFFSET ?",
                                 (search, limit, offset)).fetchall()
                return self.send_json(200, [dict(r, body=json.loads(r["body"])) for r in rows])
            if self.path.startswith("/api/rules/") and self.path.endswith("/versions"):
                if not self.require(c, "viewer"): return
                name = self.route.split("/")[3]
                cur = c.execute("SELECT * FROM rules WHERE name=?", (name,)).fetchone()
                if not cur: return self.send_json(404, {"error": "rule not found"})
                hist = c.execute("SELECT version,body,changed_by,changed FROM rule_history WHERE rule_id=? ORDER BY version DESC", (cur["id"],)).fetchall()
                return self.send_json(200, {"name": name, "status": cur["status"], "current_version": cur["version"],
                    "current": json.loads(cur["body"]),
                    "history": [dict(r, body=json.loads(r["body"])) for r in hist]})
            if self.route == "/api/audit":
                if not self.require(c, "admin"): return
                rows = c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200").fetchall()
                return self.send_json(200, [dict(r) for r in rows])
            if self.route == "/api/users":
                if not self.require(c, "admin"): return
                rows = c.execute("SELECT id,username,role,created FROM users").fetchall()
                return self.send_json(200, [dict(r) for r in rows])
            if self.path.startswith("/api/cep/stats"):
                if not self.require(c, "viewer"): return
                q = parse_qs(urlparse(self.path).query)
                return self.send_json(200, cep.stats(q.get("stream",["default"])[0], q.get("field",[None])[0]))
            if self.route == "/api/dashboard":
                if not self.require(c, "viewer"): return
                by_status = {r["status"]: r["n"] for r in c.execute(
                    "SELECT status, COUNT(*) n FROM rules GROUP BY status").fetchall()}
                top = c.execute("SELECT fired, COUNT(*) n FROM eval_history GROUP BY fired ORDER BY n DESC LIMIT 8").fetchall()
                recent = c.execute("SELECT ts,actor,fired,ms FROM eval_history ORDER BY id DESC LIMIT 10").fetchall()
                h = c.execute("SELECT COUNT(*) n, AVG(ms) avg_ms FROM eval_history").fetchone()
                return self.send_json(200, {
                    "rules_by_status": by_status,
                    "policies": c.execute("SELECT COUNT(*) FROM policies").fetchone()[0],
                    "pending_approvals": c.execute("SELECT COUNT(*) FROM approvals WHERE status='pending'").fetchone()[0],
                    "evaluations": h["n"], "avg_ms": round(h["avg_ms"] or 0, 2),
                    "top_fired": [dict(r) for r in top],
                    "recent": [dict(r) for r in recent],
                    "users": c.execute("SELECT COUNT(*) FROM users").fetchone()[0]})
            if self.route == "/api/metrics":
                if not self.require(c, "viewer"): return
                h = c.execute("SELECT COUNT(*) n, AVG(ms) avg_ms FROM eval_history").fetchone()
                top = c.execute("SELECT fired, COUNT(*) n FROM eval_history GROUP BY fired ORDER BY n DESC LIMIT 10").fetchall()
                return self.send_json(200, {"evaluations": h["n"], "avg_ms": h["avg_ms"] or 0,
                    "rules": c.execute("SELECT COUNT(*) FROM rules").fetchone()[0],
                    "top_fired": [dict(r) for r in top]})
            if self.route == "/api/export":
                if not self.require(c, "viewer"): return
                rows = c.execute("SELECT body,env,workspace FROM rules").fetchall()
                return self.send_json(200, {"pack": "droplet-rules", "version": 1,
                    "rules": [dict(body=json.loads(r["body"]), env=r["env"], workspace=r["workspace"]) for r in rows]})
            if self.route == "/api/workspaces":
                if not self.require(c, "viewer"): return
                return self.send_json(200, [dict(r) for r in c.execute("SELECT * FROM workspaces").fetchall()])
            if self.route == "/api/dmn/tables":
                if not self.require(c, "viewer"): return
                return self.send_json(200, [dict(r, body=json.loads(r["body"])) for r in
                    c.execute("SELECT name,body,updated FROM dmn_tables").fetchall()])
            if self.route == "/api/policies":
                if not self.require(c, "viewer"): return
                return self.send_json(200, [dict(r, body=json.loads(r["body"])) for r in
                    c.execute("SELECT name,body,version,updated FROM policies").fetchall()])
            if self.route == "/api/openapi.json":
                return self.send_json(200, {"openapi":"3.0.0","info":{"title":"Droplet","version":"1.0"},
                  "paths":{p:{"post":{"summary":p}} for p in ["/api/evaluate","/api/policies/evaluate","/api/dmn/evaluate","/api/explain","/api/simulate"]}})
            if self.route == "/api/roles":
                if not self.require(c, "viewer"): return
                custom = {r["name"]: json.loads(r["permissions"]) for r in c.execute("SELECT * FROM roles").fetchall()}
                return self.send_json(200, {"permissions": PERMISSIONS, "builtin": BUILTIN, "custom": custom})
            if self.route == "/api/approvals":
                if not self.require(c, "viewer"): return
                rows = []
                for r in c.execute("SELECT * FROM approvals ORDER BY id DESC").fetchall():
                    cur = c.execute("SELECT body,version FROM rules WHERE name=?", (r["rule"],)).fetchone()
                    rows.append({**{k: r[k] for k in ("id","rule","requested_by","status","created","decided_by")},
                                 "proposed": json.loads(r["body"]),
                                 "current": json.loads(cur["body"]) if cur else None,
                                 "current_version": cur["version"] if cur else 0})
                return self.send_json(200, rows)
            if self.route == "/api/sso/login":
                cfg = sso.config()
                if not cfg: return self.send_json(501, {"error": "SSO not configured"})
                url, state = sso.login_url(cfg)
                self.send_response(302); self.send_header("Location", url)
                self.send_header("Set-Cookie", f"droplet_sso_state={state}; HttpOnly; SameSite=Lax; Path=/; Max-Age=600")
                self.end_headers(); return
            if self.path.startswith("/api/sso/callback"):
                cfg = sso.config()
                if not cfg: return self.send_json(501, {"error": "SSO not configured"})
                q = parse_qs(urlparse(self.path).query)
                cookie = dict(x.strip().split("=",1) for x in (self.headers.get("Cookie") or "").split(";") if "=" in x)
                if not q.get("state") or q["state"][0] != cookie.get("droplet_sso_state"):
                    return self.send_json(400, {"error": "bad state"})
                claims = sso.exchange(cfg, q["code"][0])
                username = claims.get("email") or claims.get("sub")
                role = sso.role_for(cfg, claims)
                row = c.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
                if not row:
                    c.execute("INSERT INTO users(username,pw,role,created) VALUES(?,?,?,?)",
                              (username, hash_pw(secrets.token_urlsafe(32)), role, time.time()))
                    uid = c.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()["id"]
                else: uid = row["id"]
                tok, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
                c.execute("INSERT INTO sessions VALUES(?,?,?,?)",
                          (hashlib.sha256(tok.encode()).hexdigest(), uid, csrf, time.time()+8*3600))
                audit(c, username, "sso_login", role); c.commit()
                self.send_response(302); self.send_header("Location", "/")
                self.send_header("Set-Cookie", f"droplet_session={tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800")
                self.end_headers(); return
            self.send_json(404, {"error": "not found"})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            import traceback; traceback.print_exc()
            try: self.send_json(500, {"error": f"server error: {e}"})
            except Exception: pass
        finally: c.close()

    def do_POST(self):
        if self.rate_limited(): return self.send_json(429, {"error": "rate limited"})
        c = db()
        self.route = urlparse(self.path).path
        try:
            data = self.body()
            if self.route == "/api/login":
                row = c.execute("SELECT * FROM users WHERE username=?",
                                (data.get("username", ""),)).fetchone()
                if row and row["totp_on"] and not totp.verify(row["totp"], data.get("totp","")):
                    return self.send_json(401, {"error": "totp required/invalid"})
                if not row or not check_pw(data.get("password", ""), row["pw"]):
                    audit(c, data.get("username", "?"), "login_failed"); c.commit()
                    return self.send_json(401, {"error": "invalid credentials"})
                tok, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
                c.execute("INSERT INTO sessions VALUES(?,?,?,?)",
                          (hashlib.sha256(tok.encode()).hexdigest(), row["id"], csrf,
                           time.time() + 8 * 3600))
                audit(c, row["username"], "login"); c.commit()
                return self.send_json(200, {"username": row["username"], "role": row["role"], "csrf": csrf},
                    {"Set-Cookie": f"droplet_session={tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800"})
            if self.route == "/api/logout":
                if not self.require(c, "viewer"): return
                return self.send_json(200, {"ok": True},
                    {"Set-Cookie": "droplet_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"})
            if self.route == "/api/evaluate":
                u = self.require(c, "viewer")
                if not u: return
                rules = data.get("rules")
                if rules is None:
                    rules = [json.loads(r["body"]) for r in c.execute(
                        "SELECT body FROM rules WHERE env=? AND workspace=? AND status='active'",
                        (data.get("env","prod"), self.headers.get("X-Workspace","default"))).fetchall()]
                fact = data.get("fact", {})
                if data.get("mapping"):
                    m = c.execute("SELECT * FROM mappings WHERE name=?", (data["mapping"],)).fetchone()
                    if m: fact = apply_mapping(fact, json.loads(m["mapping"]), json.loads(m["transforms"] or "{}"))
                _t0 = time.time(); out = evaluate(rules, fact)
                c.execute("INSERT INTO eval_history(ts,actor,fired,ms) VALUES(?,?,?,?)",
                          (time.time(), u["username"], ",".join(out["fired"]), (time.time()-_t0)*1000))
                for wh in c.execute("SELECT url,rule FROM webhooks").fetchall():
                    if not wh["rule"] or wh["rule"] in out["fired"]:
                        _fire_webhook(wh["url"], {"fired": out["fired"], "result": out["result"]})
                audit(c, u["username"], "evaluate", ",".join(out["fired"])); c.commit()
                return self.send_json(200, out)
            if self.route == "/api/rules":
                u = self.require(c, "editor")
                if not u: return
                rule = data["rule"]; name = rule["name"]
                old = c.execute("SELECT * FROM rules WHERE name=?", (name,)).fetchone()
                if old:
                    c.execute("INSERT INTO rule_history(rule_id,version,body,changed_by,changed) VALUES(?,?,?,?,?)",
                              (old["id"], old["version"], old["body"], u["username"], time.time()))
                    c.execute("UPDATE rules SET body=?,version=version+1,updated_by=?,updated=? WHERE name=?",
                              (json.dumps(rule), u["username"], time.time(), name))
                    ver = old["version"] + 1
                else:
                    c.execute("INSERT INTO rules(name,body,version,updated_by,updated) VALUES(?,?,1,?,?)",
                              (name, json.dumps(rule), u["username"], time.time())); ver = 1
                audit(c, u["username"], "rule_save", f"{name} v{ver}"); c.commit()
                return self.send_json(200, {"name": name, "version": ver})
            if self.path.startswith("/api/rules/") and self.path.endswith("/status"):
                u = self.require(c, "editor")
                if not u: return
                name = self.route.split("/")[3]; status = data.get("status")
                if status not in ("active", "inactive", "draft", "archived"):
                    return self.send_json(400, {"error": "status must be active|inactive|draft|archived"})
                c.execute("UPDATE rules SET status=?,updated_by=?,updated=? WHERE name=?", (status, u["username"], time.time(), name))
                audit(c, u["username"], "rule_status", f"{name} -> {status}"); c.commit()
                return self.send_json(200, {"name": name, "status": status})
            if self.path.startswith("/api/rules/") and self.path.endswith("/rollback"):
                u = self.require(c, "editor")
                if not u: return
                name = self.route.split("/")[3]; ver = int(data["version"])
                cur = c.execute("SELECT * FROM rules WHERE name=?", (name,)).fetchone()
                hist = c.execute("SELECT * FROM rule_history WHERE rule_id=? AND version=?", (cur["id"], ver)).fetchone()
                if not hist: return self.send_json(404, {"error": "version not found"})
                c.execute("INSERT INTO rule_history(rule_id,version,body,changed_by,changed) VALUES(?,?,?,?,?)",
                          (cur["id"], cur["version"], cur["body"], u["username"], time.time()))
                c.execute("UPDATE rules SET body=?,version=version+1,updated_by=?,updated=? WHERE name=?",
                          (hist["body"], u["username"], time.time(), name))
                audit(c, u["username"], "rule_rollback", f"{name} to v{ver}"); c.commit()
                return self.send_json(200, {"name": name, "rolled_back_to": ver, "version": cur["version"] + 1})
            if self.route == "/api/users":
                u = self.require(c, "admin")
                if not u: return
                if len(data.get("password", "")) < 10:
                    return self.send_json(400, {"error": "role invalid or password <10 chars"})
                c.execute("INSERT INTO users(username,pw,role,created) VALUES(?,?,?,?)",
                          (data["username"], hash_pw(data["password"]), data["role"], time.time()))
                audit(c, u["username"], "user_create", data["username"]); c.commit()
                return self.send_json(201, {"ok": True})
            if self.route == "/api/dmn/evaluate":
                u = self.require(c, "viewer")
                if not u: return
                out = evaluate_table(data["table"], data.get("fact", {}))
                audit(c, u["username"], "dmn_evaluate", data["table"].get("name","")); c.commit()
                return self.send_json(200, out)
            if self.route == "/api/import/drl":
                u = self.require(c, "editor")
                if not u: return
                imported = parse_drl(data.get("drl", ""))
                for rule in imported:
                    old = c.execute("SELECT id FROM rules WHERE name=?", (rule["name"],)).fetchone()
                    if old:
                        c.execute("UPDATE rules SET body=?,version=version+1,updated_by=?,updated=? WHERE name=?",
                                  (json.dumps(rule), u["username"], time.time(), rule["name"]))
                    else:
                        c.execute("INSERT INTO rules(name,body,version,updated_by,updated) VALUES(?,?,1,?,?)",
                                  (rule["name"], json.dumps(rule), u["username"], time.time()))
                audit(c, u["username"], "drl_import", str(len(imported))); c.commit()
                return self.send_json(200, {"imported": [r["name"] for r in imported]})
            if self.route == "/api/cep/ingest":
                u = self.require(c, "editor")
                if not u: return
                ev = data.get("event", {})
                if data.get("field"): ev["_agg_field"] = data["field"]
                return self.send_json(200, cep.ingest(data.get("stream","default"), ev, data.get("window_seconds",300)))
            if self.route in ("/api/explain", "/api/simulate", "/api/evaluate/batch"):
                u = self.require(c, "viewer")
                if not u: return
                rules = data.get("rules") or [json.loads(r["body"]) for r in c.execute("SELECT body FROM rules WHERE status='active'").fetchall()]
                if self.route == "/api/explain": return self.send_json(200, explain(rules, data.get("fact", {})))
                return self.send_json(200, simulate(rules, data.get("facts", [])))
            if self.route == "/api/dmn/tables":
                u = self.require(c, "editor")
                if not u: return
                t = data["table"]
                c.execute("INSERT INTO dmn_tables(name,body,updated) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET body=excluded.body,updated=excluded.updated",
                          (t["name"], json.dumps(t), time.time()))
                audit(c, u["username"], "dmn_table_save", t["name"]); c.commit()
                return self.send_json(200, {"saved": t["name"]})
            if self.route == "/api/import/pack":
                u = self.require(c, "editor")
                if not u: return
                n = 0
                for item in data.get("rules", []):
                    rule = item.get("body", item)
                    c.execute("INSERT INTO rules(name,body,version,updated_by,updated,env,workspace) VALUES(?,?,1,?,?,?,?) ON CONFLICT(name) DO UPDATE SET body=excluded.body,version=rules.version+1",
                              (rule["name"], json.dumps(rule), u["username"], time.time(), item.get("env","prod"), item.get("workspace","default"))); n += 1
                audit(c, u["username"], "pack_import", str(n)); c.commit()
                return self.send_json(200, {"imported": n})
            if self.route == "/api/promote":
                u = self.require(c, "admin")
                if not u: return
                cur = c.execute("UPDATE rules SET env=? WHERE env=?", (data.get("to","prod"), data.get("from","dev")))
                audit(c, u["username"], "promote", f"{data.get('from')}->{data.get('to')}"); c.commit()
                return self.send_json(200, {"promoted": cur.rowcount})
            if self.route == "/api/workspaces":
                u = self.require(c, "admin")
                if not u: return
                c.execute("INSERT OR IGNORE INTO workspaces(name,created) VALUES(?,?)", (data["name"], time.time())); c.commit()
                return self.send_json(201, {"workspace": data["name"]})
            if self.route == "/api/webhooks":
                u = self.require(c, "admin")
                if not u: return
                if urlparse(data.get("url","")).scheme not in ("http","https"):
                    return self.send_json(400, {"error": "url must be http(s)"})
                c.execute("INSERT INTO webhooks(url,rule,created) VALUES(?,?,?)", (data["url"], data.get("rule",""), time.time())); c.commit()
                return self.send_json(201, {"ok": True})
            if self.route == "/api/assistant/draft":
                u = self.require(c, "viewer")
                if not u: return
                return self.send_json(200, draft_rule(data.get("text","")))
            if self.route == "/api/2fa/setup":
                u = self.require(c, "viewer")
                if not u: return
                secret = totp.new_secret()
                c.execute("UPDATE users SET totp=? WHERE username=?", (secret, u["username"])); c.commit()
                return self.send_json(200, {"secret": secret,
                    "otpauth": f"otpauth://totp/Droplet:{u['username']}?secret={secret}&issuer=Droplet"})
            if self.route == "/api/2fa/verify":
                u = self.require(c, "viewer")
                if not u: return
                row = c.execute("SELECT totp FROM users WHERE username=?", (u["username"],)).fetchone()
                if not row or not row["totp"] or not totp.verify(row["totp"], data.get("code","")):
                    return self.send_json(400, {"error": "invalid code"})
                c.execute("UPDATE users SET totp_on=1 WHERE username=?", (u["username"],)); c.commit()
                return self.send_json(200, {"2fa": "enabled"})
            if self.route == "/api/policies":
                u = self.require(c, "editor")
                if not u: return
                pol = data["policy"]
                c.execute("INSERT INTO policies(name,body,version,updated) VALUES(?,?,1,?) ON CONFLICT(name) DO UPDATE SET body=excluded.body,version=policies.version+1,updated=excluded.updated",
                          (pol["name"], json.dumps(pol), time.time()))
                audit(c, u["username"], "policy_save", pol["name"]); c.commit()
                return self.send_json(200, {"saved": pol["name"]})
            if self.route == "/api/policies/evaluate":
                u = self.require(c, "viewer")
                if not u: return
                pol = data.get("policy")
                if pol is None:
                    row = c.execute("SELECT body FROM policies WHERE name=?", (data.get("name",""),)).fetchone()
                    if not row: return self.send_json(404, {"error": "policy not found"})
                    pol = json.loads(row["body"])
                return self.send_json(200, evaluate_policy(pol, data.get("fact", {})))
            if self.route == "/api/roles":
                u = self.require(c, "admin")
                if not u: return
                perms = [x for x in data.get("permissions", []) if x in PERMISSIONS]
                c.execute("INSERT INTO roles(name,permissions) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET permissions=excluded.permissions",
                          (data["name"], json.dumps(perms)))
                audit(c, u["username"], "role_save", data["name"]); c.commit()
                return self.send_json(200, {"role": data["name"], "permissions": perms})
            if self.route == "/api/approvals":
                u = self.require(c, "editor")
                if not u: return
                rule = data["rule"]
                cur = c.execute("INSERT INTO approvals(rule,body,requested_by,status,created) VALUES(?,?,?,'pending',?)",
                                (rule["name"], json.dumps(rule), u["username"], time.time())); c.commit()
                return self.send_json(201, {"approval_id": cur.lastrowid, "status": "pending"})
            if self.path.startswith("/api/approvals/"):
                u = self.require(c, "admin")
                if not u: return
                aid = int(self.route.split("/")[3]); decision = data.get("decision")
                row = c.execute("SELECT * FROM approvals WHERE id=? AND status='pending'", (aid,)).fetchone()
                if not row: return self.send_json(404, {"error": "not pending"})
                if row["requested_by"] == u["username"] and os.environ.get("DROPLET_ALLOW_SELF_APPROVE") != "1":
                    return self.send_json(403, {"error": "maker-checker: cannot approve own change"})
                if decision == "approve":
                    quorum = int(os.environ.get("DROPLET_APPROVAL_QUORUM", "1"))
                    approvers = [x for x in (row["approved_by"] or "").split(",") if x]
                    if u["username"] in approvers:
                        return self.send_json(403, {"error": "already approved by you"})
                    approvers.append(u["username"])
                    if len(approvers) < quorum:
                        c.execute("UPDATE approvals SET approved_by=? WHERE id=?", (",".join(approvers), aid))
                        audit(c, u["username"], "approval_partial", f"{row['rule']} {len(approvers)}/{quorum}"); c.commit()
                        return self.send_json(200, {"status": "pending", "approvals": len(approvers), "quorum": quorum})
                    rule = json.loads(row["body"])
                    c.execute("INSERT INTO rules(name,body,version,updated_by,updated) VALUES(?,?,1,?,?) ON CONFLICT(name) DO UPDATE SET body=excluded.body,version=rules.version+1",
                              (rule["name"], row["body"], u["username"], time.time()))
                c.execute("UPDATE approvals SET status=?,decided_by=? WHERE id=?",
                          ("approved" if decision=="approve" else "rejected", u["username"], aid))
                audit(c, u["username"], "approval_"+str(decision), row["rule"]); c.commit()
                return self.send_json(200, {"status": decision})
            if self.route == "/api/mappings":
                u = self.require(c, "editor")
                if not u: return
                c.execute("INSERT INTO mappings(name,mapping,transforms) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET mapping=excluded.mapping,transforms=excluded.transforms",
                          (data["name"], json.dumps(data.get("mapping",{})), json.dumps(data.get("transforms",{}))))
                audit(c, u["username"], "mapping_save", data["name"]); c.commit()
                return self.send_json(200, {"ok": True})
            if self.route == "/api/settings":
                u = self.require(c, "admin")
                if not u: return
                for k, v in data.items():
                    if k.endswith("_secret") and v in ("", "••••"): continue
                    c.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                              (k, json.dumps(v)))
                audit(c, u["username"], "settings_update", ",".join(data.keys())); c.commit()
                return self.send_json(200, {"ok": True})
            if self.route == "/api/groups":
                u = self.require(c, "admin")
                if not u: return
                c.execute("INSERT INTO groups(name,role,members) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET role=excluded.role,members=excluded.members",
                          (data["name"], data.get("role","viewer"), json.dumps(data.get("members",[]))))
                audit(c, u["username"], "group_save", data["name"]); c.commit()
                return self.send_json(200, {"ok": True})
            if self.route == "/scim/v2/Users":
                u = self.require(c, "admin")
                if not u: return
                name = data.get("userName"); role = data.get("role", "viewer")
                if role not in ROLES: role = "viewer"
                c.execute("INSERT INTO users(username,pw,role,created) VALUES(?,?,?,?) ON CONFLICT(username) DO UPDATE SET role=excluded.role",
                          (name, hash_pw(secrets.token_urlsafe(24)), role, time.time()))
                audit(c, u["username"], "scim_provision", name); c.commit()
                return self.send_json(201, {"userName": name, "role": role, "active": True})
            if self.route == "/api/chat":
                u = self.require(c, "viewer")
                if not u: return
                msg = (data.get("message") or "").strip()
                rules = [json.loads(r["body"]) for r in c.execute("SELECT body FROM rules WHERE status='active'").fetchall()]
                if msg.lower().startswith(("when ", "create rule", "make rule")):
                    txt = msg.replace("create rule","").replace("make rule","").strip()
                    draft = llm_draft(txt) or draft_rule(txt)
                    return self.send_json(200, {"reply": "Drafted a rule — review, then Save.", "artifact": {"type":"rule","data":draft}})
                if msg.startswith("{"):
                    try: fact = json.loads(msg)
                    except Exception: return self.send_json(200, {"reply":"That JSON did not parse."})
                    out = explain(rules, fact)
                    return self.send_json(200, {"reply": f"Fired: {', '.join(out['fired']) or 'nothing'}", "artifact":{"type":"result","data":out}})
                if "list" in msg.lower() and "rule" in msg.lower():
                    return self.send_json(200, {"reply": "Rules: " + ", ".join(r["name"] for r in rules)})
                if "polic" in msg.lower():
                    names = [r["name"] for r in c.execute("SELECT name FROM policies").fetchall()]
                    return self.send_json(200, {"reply": "Policies: " + ", ".join(names)})
                return self.send_json(200, {"reply": "Try: 'when order.total > 1000 set order.tier to gold', paste a fact JSON to evaluate, or ask 'list rules'."})
            if self.route == "/api/tests/run":
                if not self.require(c, "viewer"): return
                rules = [json.loads(r["body"]) for r in c.execute("SELECT body FROM rules WHERE status='active'").fetchall()]
                cases = data.get("cases")
                if cases is None:
                    row = c.execute("SELECT cases FROM test_suites WHERE name=?", (data.get("suite","default"),)).fetchone()
                    cases = json.loads(row["cases"]) if row else []
                return self.send_json(200, run_suite(rules, cases))
            if self.route == "/api/tests":
                u = self.require(c, "editor")
                if not u: return
                c.execute("INSERT INTO test_suites(name,cases,updated) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET cases=excluded.cases,updated=excluded.updated"
                          if not os.environ.get("DATABASE_URL","").startswith("postgres") else
                          "INSERT INTO test_suites(name,cases,updated) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET cases=EXCLUDED.cases,updated=EXCLUDED.updated",
                          (data.get("name","default"), json.dumps(data["cases"]), time.time()))
                audit(c, u["username"], "test_suite_save", data.get("name","default")); c.commit()
                return self.send_json(200, {"ok": True})
            if self.route == "/api/api-keys":
                u = self.require(c, "admin")
                if not u: return
                key = "drop_" + secrets.token_urlsafe(32)
                c.execute("INSERT INTO api_keys(name,key_hash,role,created) VALUES(?,?,?,?)",
                          (data.get("name", "key"), hashlib.sha256(key.encode()).hexdigest(),
                           data.get("role", "viewer"), time.time()))
                audit(c, u["username"], "api_key_create", data.get("name", "key")); c.commit()
                return self.send_json(201, {"api_key": key, "note": "shown once"})
            self.send_json(404, {"error": "not found"})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            try: self.send_json(400, {"error": str(e)})
            except Exception: pass
        finally: c.close()

    def do_DELETE(self):
        c = db()
        try:
            if self.path.startswith("/api/rules/"):
                u = self.require(c, "editor")
                if not u: return
                name = self.path.split("/", 3)[3]
                c.execute("DELETE FROM rules WHERE name=?", (name,))
                audit(c, u["username"], "rule_delete", name); c.commit()
                return self.send_json(200, {"ok": True})
            self.send_json(404, {"error": "not found"})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            import traceback; traceback.print_exc()
            try: self.send_json(500, {"error": f"server error: {e}"})
            except Exception: pass
        finally: c.close()

def main():
    seed(); port = int(os.environ.get("PORT", "8080"))
    print(f"[droplet] http://0.0.0.0:{port}")
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()

if __name__ == "__main__":
    main()
