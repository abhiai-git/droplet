# Droplet API

Base: `http://localhost:8080` · OpenAPI: `GET /api/openapi.json`
Auth: session cookie + `X-CSRF` header, or `X-API-Key: drop_…`

## Evaluate
`POST /api/evaluate` — `{"fact":{...}, "mapping":"amex-feed"?}`
→ `{"fired":[...], "result":{...}}`
`POST /api/evaluate/batch` · `POST /api/explain` · `POST /api/simulate`

## Rules
- `GET /api/rules?q=&limit=&offset=` — search + paginate
- `POST /api/rules` — `{"rule":{name,salience,when,then}}` (new version)
- `POST /api/rules/{name}/status` — `{"status":"active|inactive|draft|archived"}`
- `GET /api/rules/{name}/versions` · `POST /api/rules/{name}/rollback` `{"version":1}`
- `DELETE /api/rules/{name}`

## Policies / DMN / DRL / CEP
- `GET|POST /api/policies` · `POST /api/policies/evaluate`
- `POST /api/dmn/evaluate` · `GET|POST /api/dmn/tables`
- `POST /api/import/drl` — `{"drl":"rule ..."}`
- `POST /api/cep/ingest` · `GET /api/cep/stats?stream=&field=`

## Assistant
`POST /api/chat` `{"message":"when order.total > 1000 set order.tier to gold"}`
`POST /api/assistant/draft`

## Approvals / RBAC / admin
- `GET|POST /api/approvals` · `POST /api/approvals/{id}` `{"decision":"approve|reject"}`
- `GET|POST /api/roles` · `/api/groups` · `/api/users` · `/api/settings`
- `POST /scim/v2/Users` · `POST /api/api-keys`

## Mapping / tests / analysis
- `GET|POST /api/mappings` — field mapping + transforms
- `POST /api/tests` · `POST /api/tests/run`
- `GET /api/analyze` — conflict detection

## Ops
`GET /api/health` · `GET /api/dashboard` · `GET /metrics` (Prometheus)
`GET /api/audit` · `GET /api/audit/export` (SIEM)
`POST /api/export` · `/api/import/pack` · `/api/promote`
`GET|POST /api/workspaces` · `/api/webhooks`
