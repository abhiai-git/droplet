# Droplet — rules that flow

<img src="docs/logo.webp" width="140" alt="Droplet mascot">

Open-source, modern rule engine in the spirit of Drools: facts in, rules fire
(forward-chaining, salience-ordered), decisions out — with a clean web UI and
enterprise security built in. Zero dependencies (Python 3.10+ stdlib).

## Quick start
```bash
DROPLET_ADMIN_PASSWORD="$DROPLET_ADMIN_PASSWORD" python3 -m droplet.server
# open http://localhost:8080  (admin / your password)
```
Docker: `docker build -t droplet . && docker run -p 8080:8080 -e DROPLET_ADMIN_PASSWORD="$DROPLET_ADMIN_PASSWORD" droplet`

## Rules (JSON)
```json
{"name":"high-value-order","salience":10,"enabled":true,
 "when":{"all":[{"field":"order.total","op":">","value":1000},
                {"field":"customer.age_days","op":"<","value":30}]},
 "then":[{"set":"order.tier","value":"gold"},{"flag":"order.review"}]}
```
Operators: `== != > >= < <= in not_in contains between exists`, logic `all/any/not`.
Actions: `set`, `flag`, `add`. Rules re-evaluate until none match (forward chaining).

## API
- `POST /api/login` · `GET /api/rules` · `POST /api/rules` (editor+) · `DELETE /api/rules/:name`
- `POST /api/evaluate` `{"fact": {...}}` → `{"result": {...}, "fired": [...]}`
- `POST /api/users`, `GET /api/audit`, `POST /api/api-keys` (admin)
- API keys: send `X-API-Key: drop_...` (shown once, stored SHA-256 hashed)

## Enterprise security
PBKDF2-HMAC-SHA256 (600k iters) passwords · HttpOnly SameSite=Strict sessions
(hashed at rest, 8h expiry) · CSRF tokens · RBAC (viewer/editor/admin) ·
full audit log · rule version history · API keys with roles · rate limiting ·
security headers (CSP, frame-deny, nosniff) · 1MB body cap.

## Tests
`python3 -m unittest discover tests`

## Roadmap
DMN decision tables · DRL import · CEP windows · SSO/OIDC · clustering · rule simulation/backtesting.

Apache-2.0. Not affiliated with Apache KIE/Drools.

## DMN, DRL import, SSO, visual builder
- DMN: `POST /api/dmn/evaluate` {table, fact}; hit policies FIRST/UNIQUE/COLLECT; cells `-`, `>100`, `1..10`, `in:a,b`.
- DRL import: `POST /api/import/drl` {"drl": "..."} converts Drools rules to Droplet rules.
- SSO/OIDC: set DROPLET_OIDC_ISSUER, _CLIENT_ID, _CLIENT_SECRET, _REDIRECT; login at `/api/sso/login`; optional _ROLE and _ADMIN_GROUP.
- Visual rule builder in UI: conditions + action rows build rule JSON.

## Iterations 1-10
CEP windows, explain/simulate, DMN persistence, rule packs + promotion, metrics,
workspaces, webhooks, NL assistant, benchmark, TOTP 2FA + CI. See ITERATIONS.md.

## Deploy in minutes
- Render: connect repo, Blueprint uses render.yaml (persistent disk + generated admin password)
- Fly.io: `fly launch --copy-config && fly volumes create data --size 1 && fly secrets set DROPLET_ADMIN_PASSWORD="$DROPLET_ADMIN_PASSWORD" && fly deploy`
- Railway/Heroku-style: Procfile included, set DROPLET_ADMIN_PASSWORD
- Any VM/VPS: `docker compose up -d`
- AWS/GCP/Azure: push image to ECR/Artifact Registry/ACR, run on ECS/Cloud Run/Container Apps with a persistent volume for /data
Note: SQLite = single instance. For multi-instance HA, move storage to Postgres (roadmap).

![Droplet](docs/screenshot.png)

## Policies (if/elif/else)
Stored versioned in DB: `POST /api/policies`, `GET /api/policies`, `POST /api/policies/evaluate` {name, fact}. Example order-approval seeded.

## Granular RBAC + approvals + SDKs
16 resource:action permissions, builtin viewer/editor/admin, custom roles
(`GET/POST /api/roles`), maker-checker approval workflow (`/api/approvals`,
self-approval blocked), OpenAPI at `/api/openapi.json`, SDKs in `sdk/` (Python + JS).

## Production / HA
- **Postgres:** `DATABASE_URL=postgres://user:pass@host:5432/droplet` + `pip install -r requirements-postgres.txt`. Enables multiple replicas. SQLite remains zero-config default.
- **LLM drafting:** `DROPLET_LLM_API_KEY=...` (any OpenAI-compatible endpoint; `DROPLET_LLM_BASE_URL`, `DROPLET_LLM_MODEL`). Falls back to pattern drafting.
- **Rule tests:** `POST /api/tests` save suite, `POST /api/tests/run` regression-run before approval.
- **Audit:** hash-chained (tamper-evident) entries.
- **Deploy:** Helm chart `deploy/helm/droplet`, Terraform notes `deploy/terraform`, VS Code extension stub `editors/vscode`.
- **Enterprise skin:** toggle in UI header (light, muted mascot).
- **Engine:** compiled incremental agenda, ~1,700 evals/s @100 rules (benchmark.py).

### LLM providers
`DROPLET_LLM_PROVIDER=openai|anthropic|bedrock` (auto-detected from keys).
- OpenAI: `OPENAI_API_KEY`, model `gpt-4o-mini` default, any OpenAI-compatible base URL.
- Claude: `ANTHROPIC_API_KEY`, model `claude-sonnet-4-5` default.
- Bedrock: AWS credentials/IAM role + `AWS_REGION`, model `anthropic.claude-sonnet-4-5-20250929-v1:0` default, `pip install boto3`.
Check active provider at `GET /api/health`.
