variable "minio_root_password" {
  type      = string
  sensitive = true
}

variable "minio_shop_api_secret_key" {
  type      = string
  sensitive = true
}

# Sprint 11: MinIO identity of the SOAR (least-privilege policy in config/case-management/).
variable "minio_soar_secret_key" {
  type      = string
  sensitive = true
}

variable "postgres_password" {
  type      = string
  sensitive = true
}

variable "postgres_shop_app_password" {
  type      = string
  sensitive = true
}

variable "labels" {
  type = map(string)
}

variable "minio_root_user" {
  type    = string
  default = "minio-admin"
}

variable "storage_size" {
  description = "PVC size per stateful workload (k3s local-path)."
  type        = string
  default     = "2Gi"
}

# Pinned 2026-12-17 from the registries (digests) and GitHub releases (charts).
# MinIO: upstream stopped publishing community images (Oct 2025) and archived the
# repository (Apr 2026); DEC-005 named the free Chainguard image as the fallback.
# Chainguard's free tier only serves :latest, so the digest IS the pin.
locals {
  images = {
    minio        = "cgr.dev/chainguard/minio@sha256:3614fc2e165a6ac257b6481a0ce244522e3caeff331dae97ce80620cf1720486"
    minio_client = "cgr.dev/chainguard/minio-client@sha256:691a77d4c8d07b48e5a3a7c5b0fb33345ac405c5dfc925ba2daeb6b55f117fc9"
    postgres     = "docker.io/library/postgres:17.12-alpine@sha256:af0fdbc877fc571fd90e131fc083cd84b6ab35e2123a34192592c016cffb8428"
    python       = "docker.io/library/python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
    nginx        = "docker.io/nginxinc/nginx-unprivileged:1.28.2@sha256:0b31859f91f223bd3f741a25946839012740b31dcb4b7f29a79f229ed4e0c5d6"
  }
  charts = {
    falco      = { repository = "https://falcosecurity.github.io/charts", version = "9.2.2" } # 2026-10-30
    fluent_bit = { repository = "https://fluent.github.io/helm-charts", version = "0.59.0" }  # 2026-11-30
  }
}
