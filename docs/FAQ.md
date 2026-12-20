# Droplet FAQ

## Rule vs policy — what's the difference?
- **Rule** = one condition → actions. Many rules can fire on the same fact, in
  salience order, chaining into each other. Example: `order.total > 1000 → tier=gold`.
  Use rules for independent, composable logic (fraud flags, pricing, enrichment).
- **Policy** = one decision with if / elif / else branches. Exactly one branch
  wins. Example: `>5000 manual-review, elif >1000 manager-approve, else auto-approve`.
  Use policies when outcomes are mutually exclusive (approvals, routing, eligibility).
- Rule of thumb: many things can be true → rules. One outcome must win → policy.

## How do millions of rules work?
Partition: workspaces × environments × status (only active evaluate) × field
index (irrelevant rules never tested). Millions stored across tenants/history;
thousands active per workspace. See README "Scale".

## Custom fields per source system?
Define a field mapping once (`POST /api/mappings`) with transforms
(scale cents→dollars, bool, upper…), then evaluate with `{"mapping":"amex-feed"}`.

## Who can change rules?
RBAC: viewer reads, editor drafts/submits, admin approves. Maker-checker:
authors cannot approve their own change; quorum configurable.

## Versioning / rollback?
Every save is a new version. Roll back any rule to any prior version; status
active/inactive/draft/archived controls whether it fires.

## LLM drafting — where does my data go?
Nowhere by default (pattern drafting). With a provider: OpenAI, Anthropic, or
AWS Bedrock (stays in your AWS account). Drafts always need human approval.

## Drools migration?
Import `.drl` via `POST /api/import/drl`; DMN tables supported natively.
Subset parsers — review imported rules before activating.

## Deploy / HA?
Docker/Render/Fly/Helm. SQLite single-instance; Postgres (`DATABASE_URL`)
for multi-replica HA.

## Security?
PBKDF2 passwords, CSRF, rate limits, TOTP 2FA, OIDC SSO, SCIM, hashed API
keys, hash-chained audit with SIEM export. See SECURITY.md.
