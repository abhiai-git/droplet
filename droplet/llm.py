"""LLM rule drafting via any OpenAI-compatible endpoint.
Env: DROPLET_LLM_API_KEY, DROPLET_LLM_BASE_URL (default https://api.openai.com/v1),
DROPLET_LLM_MODEL (default gpt-4o-mini). Falls back to pattern drafting when unset."""
import json, os, urllib.request

def llm_draft(text):
    key = os.environ.get("DROPLET_LLM_API_KEY")
    if not key:
        return None
    base = os.environ.get("DROPLET_LLM_BASE_URL", "https://api.openai.com/v1")
    model = os.environ.get("DROPLET_LLM_MODEL", "gpt-4o-mini")
    prompt = ("Convert to a Droplet rule JSON only, no prose. Schema: "
              '{"name":kebab,"salience":int,"enabled":true,'
              '"when":{"field":"a.b","op":">|>=|<|<=|==|!=|in|contains","value":any} '
              'or {"all":[...]} or {"any":[...]},'
              '"then":[{"set":"a.b","value":any}|{"flag":"a.b"}|{"add":"a.b","value":num}]}\nRequest: ' + text)
    req = urllib.request.Request(base.rstrip("/") + "/chat/completions",
        data=json.dumps({"model": model, "messages": [{"role": "user", "content": prompt}],
                         "response_format": {"type": "json_object"}}).encode(),
        headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        content = json.loads(r.read())["choices"][0]["message"]["content"]
    rule = json.loads(content)
    if not all(k in rule for k in ("name", "when", "then")):
        raise ValueError("LLM returned invalid rule")
    rule.setdefault("salience", 0); rule.setdefault("enabled", True)
    return rule
