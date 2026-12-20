"""LLM rule drafting — OpenAI, Anthropic Claude, AWS Bedrock.
Env:
  DROPLET_LLM_PROVIDER = openai | anthropic | bedrock   (auto-detected if unset)
  OpenAI:    DROPLET_LLM_API_KEY / OPENAI_API_KEY, DROPLET_LLM_BASE_URL, DROPLET_LLM_MODEL (gpt-4o-mini)
  Anthropic: ANTHROPIC_API_KEY, DROPLET_LLM_MODEL (claude-sonnet-4-5)
  Bedrock:   AWS credentials (env/IAM role), AWS_REGION, DROPLET_LLM_MODEL
             (anthropic.claude-sonnet-4-5-20250929-v1:0) — needs boto3
Falls back to pattern drafting when no provider configured."""
import json, os, urllib.request

SCHEMA = ('Convert to a Droplet rule JSON only, no prose. Schema: '
          '{"name":kebab,"salience":int,"enabled":true,'
          '"when":{"field":"a.b","op":">|>=|<|<=|==|!=|in|contains","value":any} '
          'or {"all":[...]} or {"any":[...]},'
          '"then":[{"set":"a.b","value":any}|{"flag":"a.b"}|{"add":"a.b","value":num}]}\nRequest: ')

def _provider():
    p = os.environ.get("DROPLET_LLM_PROVIDER", "").lower()
    if p: return p
    if os.environ.get("ANTHROPIC_API_KEY"): return "anthropic"
    if os.environ.get("DROPLET_LLM_API_KEY") or os.environ.get("OPENAI_API_KEY"): return "openai"
    if os.environ.get("AWS_ACCESS_KEY_ID") or os.environ.get("AWS_PROFILE"): return "bedrock"
    return None

def _post(url, payload, headers):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json", **headers})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())

def _openai(text):
    key = os.environ.get("DROPLET_LLM_API_KEY") or os.environ["OPENAI_API_KEY"]
    base = os.environ.get("DROPLET_LLM_BASE_URL", "https://api.openai.com/v1")
    out = _post(base.rstrip("/") + "/chat/completions",
                {"model": os.environ.get("DROPLET_LLM_MODEL", "gpt-4o-mini"),
                 "messages": [{"role": "user", "content": SCHEMA + text}],
                 "response_format": {"type": "json_object"}},
                {"Authorization": "Bearer " + key})
    return out["choices"][0]["message"]["content"]

def _anthropic(text):
    out = _post("https://api.anthropic.com/v1/messages",
                {"model": os.environ.get("DROPLET_LLM_MODEL", "claude-sonnet-4-5"),
                 "max_tokens": 1024,
                 "messages": [{"role": "user", "content": SCHEMA + text}]},
                {"x-api-key": os.environ["ANTHROPIC_API_KEY"],
                 "anthropic-version": "2023-06-01"})
    return "".join(b.get("text", "") for b in out["content"])

def _bedrock(text):
    import boto3  # optional: pip install boto3
    client = boto3.client("bedrock-runtime",
                          region_name=os.environ.get("AWS_REGION", "us-east-1"))
    out = client.converse(
        modelId=os.environ.get("DROPLET_LLM_MODEL",
                               "anthropic.claude-sonnet-4-5-20250929-v1:0"),
        messages=[{"role": "user", "content": [{"text": SCHEMA + text}]}],
        inferenceConfig={"maxTokens": 1024})
    return "".join(b.get("text", "") for b in out["output"]["message"]["content"])

def llm_draft(text):
    provider = _provider()
    if not provider:
        return None
    content = {"openai": _openai, "anthropic": _anthropic,
               "bedrock": _bedrock}[provider](text)
    content = content.strip().removeprefix("```json").removeprefix("```").removesuffix("```").strip()
    rule = json.loads(content)
    if not all(k in rule for k in ("name", "when", "then")):
        raise ValueError("LLM returned invalid rule")
    rule.setdefault("salience", 0); rule.setdefault("enabled", True)
    rule["_provider"] = provider
    return rule

def llm_status():
    return {"provider": _provider(),
            "model": os.environ.get("DROPLET_LLM_MODEL", "default")}
