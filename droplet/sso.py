"""OIDC SSO (authorization code flow). Configure via env:
DROPLET_OIDC_ISSUER, DROPLET_OIDC_CLIENT_ID, DROPLET_OIDC_CLIENT_SECRET,
DROPLET_OIDC_REDIRECT (https://your-host/api/sso/callback),
DROPLET_OIDC_ROLE (default viewer), DROPLET_OIDC_ADMIN_GROUP (optional)."""
import json, os, secrets, urllib.parse, urllib.request

def config():
    issuer = os.environ.get("DROPLET_OIDC_ISSUER", "").rstrip("/")
    cid = os.environ.get("DROPLET_OIDC_CLIENT_ID", "")
    if not issuer or not cid: return None
    return {"issuer": issuer, "client_id": cid,
            "client_secret": os.environ.get("DROPLET_OIDC_CLIENT_SECRET", ""),
            "redirect": os.environ.get("DROPLET_OIDC_REDIRECT", ""),
            "role": os.environ.get("DROPLET_OIDC_ROLE", "viewer"),
            "admin_group": os.environ.get("DROPLET_OIDC_ADMIN_GROUP", "")}

def _get(url):
    with urllib.request.urlopen(url, timeout=15) as r:
        return json.loads(r.read())

def discovery(cfg):
    return _get(cfg["issuer"] + "/.well-known/openid-configuration")

def login_url(cfg, state=None):
    d = discovery(cfg); state = state or secrets.token_urlsafe(24)
    q = urllib.parse.urlencode({"client_id": cfg["client_id"], "response_type": "code",
        "scope": "openid email profile groups", "redirect_uri": cfg["redirect"], "state": state})
    return d["authorization_endpoint"] + "?" + q, state

def exchange(cfg, code):
    d = discovery(cfg)
    data = urllib.parse.urlencode({"grant_type": "authorization_code", "code": code,
        "redirect_uri": cfg["redirect"], "client_id": cfg["client_id"],
        "client_secret": cfg["client_secret"]}).encode()
    req = urllib.request.Request(d["token_endpoint"], data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req, timeout=15) as r:
        tok = json.loads(r.read())
    req = urllib.request.Request(d["userinfo_endpoint"],
        headers={"Authorization": "Bearer " + tok["access_token"]})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read())

def role_for(cfg, claims):
    groups = claims.get("groups") or []
    if cfg["admin_group"] and cfg["admin_group"] in groups: return "admin"
    return cfg["role"] if cfg["role"] in ("viewer", "editor", "admin") else "viewer"
