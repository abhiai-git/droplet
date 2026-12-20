variable "database_url" { type = string, sensitive = true }
variable "admin_password" { type = string, sensitive = true }
# Any container platform works; example: run droplet with Postgres for HA.
output "note" { value = "Deploy image ghcr.io/abhiai-git/droplet with DATABASE_URL + DROPLET_ADMIN_PASSWORD; replicas>=2 needs Postgres." }
