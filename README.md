<div align="center">

<img src="docs/logo.png" width="160" alt="Droplet mascot">

# Droplet

### Rules that flow.

**Open-source rule engine with a chat-first UI, enterprise RBAC, maker-checker approvals, DMN tables, CEP windows, and LLM-assisted rule drafting — deployable anywhere in minutes.**

[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Dependencies](https://img.shields.io/badge/core%20deps-zero-brightgreen)
![Tests](https://img.shields.io/badge/tests-13%20passing-brightgreen)

<img src="docs/chat.png" width="880" alt="Droplet chat assistant">

**Dashboard** · **Admin settings (SSO, users, groups, integrations)**

<img src="docs/dashboard.png" width="880" alt="Droplet dashboard">

<img src="docs/settings.png" width="880" alt="Droplet admin settings">

</div>

---

## Why Droplet?

Drools is powerful — and painful. XML, Java ceremony, no modern UI, Business Central gone in Drools 10.
Droplet keeps the ideas that matter (forward chaining, salience, DMN, DRL, CEP) and rebuilds the experience:

- **Chat-first, OpenWebUI-style UI** — describe a rule in plain English, review the draft, approve, ship
- **Governance built in** — granular RBAC, custom roles, groups, maker-checker approvals with quorum, versioning + rollback, hash-chained audit
- **Zero-dependency core** — Python standard library + SQLite; Postgres when you need HA
- **LLM drafting your way** — OpenAI, Anthropic Claude, or AWS Bedrock (keep data in your account), pattern fallback with no key

## Features

| Area | What you get |
|---|---|
| **Engine** | Forward chaining, salience agenda, compiled incremental matching (~1,700 evals/s @ 100 rules), `all/any/not`, operators `== != > >= < <= in not_in contains between exists`, actions `set/flag/add`, nested fields |
| **Policies** | Stored, versioned **if / elif / else** policies |
| **DMN** | Decision tables, FIRST/UNIQUE/COLLECT hit policies, grid editor in UI, persisted tables |
| **DRL import** | Migrate Drools `.drl` rules (subset parser) |
| **CEP** | Sliding-window event streams, ingest + stats |
| **Assistant** | Chat UI: draft rules, evaluate facts, list rules/policies; LLM providers OpenAI / Claude / Bedrock |
| **Explain & simulate** | Per-rule traces, backtesting, never-fired detection, batch evaluation |
| **Rule lifecycle** | Status 🟢 active / ⚪ inactive / 🟡 draft / archived, full version history, one-click rollback |
| **Approvals** | Maker-checker queue, self-approval blocked, multi-approver quorum, proposed-vs-current diff |
| **RBAC** | 16 granular permissions, viewer/editor/admin, custom roles (e.g. auditor), user groups |
| **Admin settings** | OpenWebUI-style panel: General, Users, Groups, Access, SSO, Integrations, Approvals |
| **Dashboard** | KPI cards, top-fired chart, recent evaluations |
| **Security** | PBKDF2-HMAC-SHA256 (600k), hashed sessions, CSRF, rate limiting, security headers, TOTP 2FA, OIDC SSO, SCIM provisioning, hashed API keys |
| **Audit** | Hash-chained (tamper-evident), SIEM export endpoint |
| **Analysis** | Static conflict detection: write conflicts, identical conditions, duplicates |
| **Tests** | Stored rule regression suites, run before approval |
| **Ops** | Prometheus `/metrics`, health endpoint, webhooks (SSRF-guarded), workspaces/multi-tenancy, rule packs export/import, dev→prod promotion, OpenAPI, Python + JS SDKs |

## Quick start

```bash
git clone https://github.com/abhiai-git/droplet.git
cd droplet
DROPLET_ADMIN_PASSWORD='choose-a-strong-password' python3 -m droplet.server
# open http://localhost:8080  (user: admin)
```

No install step. Python 3.11+ standard library only.

### Docker

```bash
docker build -t droplet .
docker run -p 8080:8080 -e DROPLET_ADMIN_PASSWORD='choose-a-strong-password' droplet
# or: docker compose up
```

### Cloud

One-click configs included: **Render** (`render.yaml`, persistent disk), **Fly.io** (`fly.toml`), **Heroku-style** (`Procfile`), **Kubernetes/Helm** (`deploy/helm/droplet`), Terraform notes (`deploy/terraform`).

> **HA note:** SQLite is single-instance. For multiple replicas set Postgres (below).

## Configuration

| Env var | Purpose |
|---|---|
| `PORT` | Listen port (default 8080) |
| `DROPLET_DB` | SQLite path (default `droplet.db`) |
| `DATABASE_URL` | `postgres://…` for HA/multi-replica (`pip install -r requirements-postgres.txt`) |
| `DROPLET_ADMIN_USER` / `DROPLET_ADMIN_PASSWORD` | First admin (random password printed if unset) |
| `DROPLET_APPROVAL_QUORUM` | Distinct approvers required (default 1) |
| `DROPLET_ALLOW_SELF_APPROVE` | `1` disables maker-checker (dev only) |
| `DROPLET_OIDC_ISSUER/_CLIENT_ID/_CLIENT_SECRET/_REDIRECT/_ROLE/_ADMIN_GROUP` | OIDC SSO |
| `DROPLET_LLM_PROVIDER` | `openai` \| `anthropic` \| `bedrock` (auto-detected from keys) |
| `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` | LLM keys; `DROPLET_LLM_MODEL`, `DROPLET_LLM_BASE_URL` optional |
| `AWS_REGION` + AWS credentials | Bedrock provider (`pip install boto3`) |
| `DROPLET_ALLOW_PRIVATE_WEBHOOKS` | `1` allows webhooks to private IPs (dev only) |

Most settings are also editable in the **⚙️ Settings** admin panel. Secrets are masked on read.

## Configuring a rule

<img src="docs/configuring.gif" width="760" alt="Configuring a rule in Droplet">

## Scale: millions of rules

Honest answer: no engine evaluates millions of rules per fact — you partition.
Droplet's model: **workspaces** (tenant/domain) × **environments** (dev/prod) ×
**status** (only active rules evaluate) × **field index** (rules whose required
fields are absent are never tested) × search/pagination (`GET /api/rules?q=&limit=&offset=`).
Compile once with `CompiledRules`, evaluate many; shard by workspace across
Postgres-backed replicas. Typical production shape: thousands of active rules
per workspace, millions stored across tenants/versions/history.

## Custom field mapping

Each source system names fields differently. Define a mapping once, reuse per
rule/policy evaluation — with transforms (number/int/bool/upper/lower/scale):

```bash
curl -X POST localhost:8080/api/mappings -H 'X-API-Key: drop_…' -d '{
  "name": "amex-feed",
  "mapping": {"order_total_cents": "order.total", "cust_age": "customer.age_days"},
  "transforms": {"order.total": {"type": "scale", "factor": 0.01}}}'

curl -X POST localhost:8080/api/evaluate -H 'X-API-Key: drop_…'   -d '{"mapping": "amex-feed", "fact": {"order_total_cents": 600000, "cust_age": 5}}'
# cents → dollars, fields canonicalized, rules fire on order.total
```

## Concepts

### Rules

```json
{
  "name": "high-value-order",
  "salience": 10,
  "enabled": true,
  "when": {"field": "order.total", "op": ">", "value": 1000},
  "then": [{"set": "order.tier", "value": "gold"}, {"flag": "order.review"}]
}
```

Conditions compose with `all`, `any`, `not`. Rules fire in salience order, each once, until none match — actions can trigger later rules (forward chaining).

### Policies (if / elif / else)

```json
{
  "name": "order-approval",
  "branches": [
    {"when": {"field": "order.total", "op": ">", "value": 5000},
     "then": [{"set": "order.status", "value": "manual-review"}]},
    {"when": {"field": "order.total", "op": ">", "value": 1000},
     "then": [{"set": "order.status", "value": "manager-approve"}]}
  ],
  "else": [{"set": "order.status", "value": "auto-approve"}]
}
```

### DMN tables

Inputs, rows of cells (`-`, `>100`, `1..10`, `in:a,b`, literal), outputs, hit policy FIRST/UNIQUE/COLLECT. Edit in the UI grid or via API.

### Approvals & RBAC

Editors submit changes → pending queue → approvers (never the author) approve/reject → rule goes live with a new version. Set `DROPLET_APPROVAL_QUORUM=2` for two-person rule. Custom roles combine any of the 16 permissions; groups map teams to roles.

## API

Auth: session cookie + `X-CSRF` header, or `X-API-Key: drop_…`. OpenAPI at `/api/openapi.json`.

```bash
# evaluate
curl -X POST localhost:8080/api/evaluate -H 'X-API-Key: drop_…' \
  -d '{"fact":{"order":{"total":6000},"customer":{"age_days":5}}}'
# → {"fired":["fraud-watch","high-value-order","gold-free-shipping"], "result":{…}}
```

| Endpoint | Description |
|---|---|
| `POST /api/evaluate` · `/api/evaluate/batch` | Run active rules on a fact / many facts |
| `POST /api/explain` · `/api/simulate` | Traces; backtest + never-fired detection |
| `GET/POST /api/rules` | List / save (new version) |
| `POST /api/rules/{name}/status` | active / inactive / draft / archived |
| `GET /api/rules/{name}/versions` · `POST …/rollback` | History; roll back |
| `GET/POST /api/policies` · `POST /api/policies/evaluate` | If/elif/else policies |
| `POST /api/dmn/evaluate` · `GET/POST /api/dmn/tables` | Decision tables |
| `POST /api/import/drl` | Import Drools DRL |
| `POST /api/cep/ingest` · `GET /api/cep/stats` | Event windows |
| `POST /api/chat` · `/api/assistant/draft` | Chat assistant; NL → rule draft |
| `GET/POST /api/approvals` · `POST /api/approvals/{id}` | Approval queue; approve/reject |
| `GET/POST /api/roles` · `/api/groups` · `/api/users` | RBAC admin |
| `GET/POST /api/settings` | Admin settings (secrets masked) |
| `POST /scim/v2/Users` | SCIM provisioning |
| `POST /api/tests` · `/api/tests/run` | Rule regression suites |
| `GET /api/analyze` | Static conflict analysis |
| `GET /api/dashboard` · `/api/metrics` · `/metrics` | Dashboard data; Prometheus |
| `GET /api/audit` · `/api/audit/export` | Audit log; SIEM export |
| `POST /api/export` · `/api/import/pack` · `/api/promote` | Rule packs; dev→prod |
| `GET/POST /api/workspaces` · `/api/webhooks` · `/api/api-keys` | Tenancy, webhooks, keys |
| `GET /api/health` | Health + active LLM provider |

SDKs: `sdk/droplet.py`, `sdk/droplet.js`.

## Architecture

```
droplet/
  engine.py    compiled incremental agenda, forward chaining
  policy.py    if/elif/else policies
  dmn.py       decision tables        drl.py    Drools DRL import
  cep.py       sliding windows        insights.py explain/simulate/draft
  llm.py       OpenAI / Claude / Bedrock drafting
  rbac.py      permissions & roles    analysis.py conflict detection
  ruletests.py regression suites      sso.py / totp.py  OIDC / 2FA
  server.py    HTTP API, auth, audit, approvals, settings
static/index.html   chat-first UI (sidebar · chat · workspace · dashboard · settings)
```

SQLite by default; Postgres adapter behind `DATABASE_URL` for HA. Single process, threaded HTTP server.

## Development

```bash
python3 -m unittest discover tests   # 13 tests
python3 benchmark.py                 # ~1,700 evals/s @ 100 rules
python3 loadtest.py http://localhost:8080 drop_… 500
```

CI template: `docs/ci.yml.example` (move to `.github/workflows/` to enable).
Iteration log: `ITERATIONS.md`. Security posture: `SECURITY.md`. Lifecycle: `SUPPORT.md`.

## Honest limitations

- Engine is agenda-based, not full RETE; DRL/DMN are practical subsets, not full specs
- Postgres and LLM providers need your credentials to run live
- No SOC 2 yet — self-host in your VPC; Bedrock mode keeps LLM drafting in your AWS account
- Field-level permissions and gRPC/Kafka streaming are on the roadmap

## Roadmap

Field-level permissions · gRPC + Kafka streaming · visual rule graph · formal conflict proofs · Terraform provider · community rule packs

Docs: [FAQ](docs/FAQ.md) · [API reference](docs/API.md) — also in-app under ❓ FAQ & API docs.

## Contributing

Issues and PRs welcome. Keep the core zero-dependency; optional integrations go behind env flags. Run tests + benchmark before submitting.

## License

Apache-2.0 — see [LICENSE](LICENSE).

<div align="center"><sub>💧 Droplet — decisions, flowing.</sub></div>
