# Lab workloads (architecture §3.1 C-13 .. C-18) on top of envs/k8s-baseline
# (namespaces, PSA, RBAC, NetworkPolicies must exist first).
# Images are pulled by k3s: apply in lab BUILD mode, then switch back to run mode.
module "workloads" {
  source = "../../modules/k8s-workloads"

  minio_root_password        = var.minio_root_password
  minio_shop_api_secret_key  = var.minio_shop_api_secret_key
  minio_soar_secret_key      = var.minio_soar_secret_key
  postgres_password          = var.postgres_password
  postgres_shop_app_password = var.postgres_shop_app_password
  labels                     = var.labels
}
