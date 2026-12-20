# Security
- Auth: PBKDF2-HMAC-SHA256 (600k), hashed sessions, CSRF, rate limiting, security headers
- SSO: OIDC; 2FA: TOTP; RBAC: granular + custom roles; approvals: maker-checker + quorum (`DROPLET_APPROVAL_QUORUM`)
- Audit: hash-chained, export `/api/audit/export` for SIEM/WORM ingestion
- LLM DLP: set `DROPLET_LLM_PROVIDER=bedrock` to keep drafting inside your AWS account; no provider = no egress
- Metrics: Prometheus `/metrics`; health `/api/health`
- Report vulnerabilities via GitHub Security Advisories. No SOC 2 yet — self-host in your VPC.
