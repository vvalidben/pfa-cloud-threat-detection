# C-15 MinIO (ns storage): S3-compatible object storage, audit webhook -> Fluent Bit (LS-10).

locals {
  # config/collectors/minio/audit-webhook.env (Sprint 4) as environment variables.
  minio_audit_env = {
    for line in split("\n", file("${path.module}/../../../../config/collectors/minio/audit-webhook.env")) :
    split("=", line)[0] => join("=", slice(split("=", line), 1, length(split("=", line))))
    if length(regexall("^[A-Z_]+=", line)) > 0
  }
}

resource "kubernetes_secret_v1" "minio_root" {
  metadata {
    name      = "minio-root"
    namespace = "storage"
    labels    = var.labels
  }
  data = {
    MINIO_ROOT_USER     = var.minio_root_user
    MINIO_ROOT_PASSWORD = var.minio_root_password
    # mc reads its target from MC_HOST_<alias> (no shell in the distroless client image).
    MC_HOST_lab = "http://${var.minio_root_user}:${urlencode(var.minio_root_password)}@minio.storage.svc.cluster.local:9000"
    # shop-api identity created by the bootstrap job
    SHOP_API_SECRET_KEY = var.minio_shop_api_secret_key
    # SOAR responder identity (Sprint 11) created by minio-soar-bootstrap
    SOAR_SECRET_KEY = var.minio_soar_secret_key
  }
}

resource "kubernetes_service_v1" "minio" {
  metadata {
    name      = "minio"
    namespace = "storage"
    labels    = var.labels
  }
  spec {
    selector = { app = "minio" }
    type     = "NodePort"
    port {
      name        = "s3"
      port        = 9000
      target_port = 9000
      node_port   = 30900 # lab subnet only (ufw on vm-k3s + NetworkPolicy minio-flows)
    }
  }
}

resource "kubernetes_stateful_set_v1" "minio" {
  metadata {
    name      = "minio"
    namespace = "storage"
    labels    = merge(var.labels, { app = "minio" })
  }
  spec {
    service_name = "minio"
    replicas     = 1
    selector {
      match_labels = { app = "minio" }
    }
    template {
      metadata {
        labels = merge(var.labels, { app = "minio" })
      }
      spec {
        automount_service_account_token = false
        security_context {
          run_as_non_root = true
          run_as_user     = 65532
          fs_group        = 65532
          seccomp_profile {
            type = "RuntimeDefault"
          }
        }
        container {
          name  = "minio"
          image = local.images.minio
          args  = ["server", "/data", "--console-address", ":9001"]
          env_from {
            secret_ref {
              name = kubernetes_secret_v1.minio_root.metadata[0].name
            }
          }
          dynamic "env" {
            for_each = local.minio_audit_env
            content {
              name  = env.key
              value = env.value
            }
          }
          port {
            container_port = 9000
          }
          volume_mount {
            name       = "data"
            mount_path = "/data"
          }
          # Sprint 12: audit events wait here while Fluent Bit is down (queue_dir), instead of being dropped.
          # Not under /data: MinIO would show a top-level directory there as a bucket.
          volume_mount {
            name       = "audit-queue"
            mount_path = "/audit-queue"
          }
          readiness_probe {
            http_get {
              path = "/minio/health/ready"
              port = 9000
            }
            period_seconds = 15
          }
          resources {
            requests = { cpu = "50m", memory = "192Mi" }
            limits   = { memory = "384Mi" }
          }
          security_context {
            allow_privilege_escalation = false
            read_only_root_filesystem  = true
            capabilities {
              drop = ["ALL"]
            }
          }
        }
        volume {
          name = "audit-queue"
          empty_dir {
            size_limit = "256Mi"
          }
        }
      }
    }
    volume_claim_template {
      metadata {
        name = "data"
      }
      spec {
        access_modes = ["ReadWriteOnce"]
        resources {
          requests = { storage = var.storage_size }
        }
      }
    }
  }
}

# The distroless mc image has no shell: one mc command per init container, run in order.
resource "kubernetes_config_map_v1" "minio_policies" {
  metadata {
    name      = "minio-policies"
    namespace = "storage"
    labels    = var.labels
  }
  data = {
    "shop-api.json" = jsonencode({
      Version = "2012-10-17"
      Statement = [{
        Effect   = "Allow"
        Action   = ["s3:PutObject", "s3:GetObject"]
        Resource = ["arn:aws:s3:::shop-invoices/*"]
      }]
    })
    # Sprint 11 SOAR responder: bucket-policy repair on the lab buckets, user enable/disable (reviewed file).
    "soar-responder.json" = file("${path.module}/../../../../config/case-management/minio-policy-soar-responder.json")
  }
}

resource "kubernetes_job_v1" "minio_bootstrap" {
  metadata {
    name      = "minio-bootstrap"
    namespace = "storage"
    labels    = var.labels
  }
  spec {
    backoff_limit = 6
    template {
      metadata {
        labels = merge(var.labels, { app = "minio-bootstrap" })
      }
      spec {
        restart_policy                  = "OnFailure"
        automount_service_account_token = false
        security_context {
          run_as_non_root = true
          run_as_user     = 65532
          seccomp_profile {
            type = "RuntimeDefault"
          }
        }
        dynamic "init_container" {
          for_each = {
            "1-buckets"       = ["mb", "--ignore-existing", "lab/shop-invoices", "lab/shop-public-assets"]
            "2-user"          = ["admin", "user", "add", "lab", "shop-api", "$(SHOP_API_SECRET_KEY)"]
            "3-policy"        = ["admin", "policy", "create", "lab", "shop-api", "/policies/shop-api.json"]
            "4-policy-attach" = ["admin", "policy", "attach", "lab", "shop-api", "--user", "shop-api"]
          }
          content {
            name  = "mc-${init_container.key}"
            image = local.images.minio_client
            args  = init_container.value
            env_from {
              secret_ref {
                name = kubernetes_secret_v1.minio_root.metadata[0].name
              }
            }
            env {
              name  = "MC_CONFIG_DIR"
              value = "/tmp/mc"
            }
            volume_mount {
              name       = "policies"
              mount_path = "/policies"
            }
            volume_mount {
              name       = "tmp"
              mount_path = "/tmp"
            }
            security_context {
              allow_privilege_escalation = false
              read_only_root_filesystem  = true
              capabilities {
                drop = ["ALL"]
              }
            }
          }
        }
        container {
          name  = "mc-done"
          image = local.images.minio_client
          args  = ["ls", "lab"]
          env_from {
            secret_ref {
              name = kubernetes_secret_v1.minio_root.metadata[0].name
            }
          }
          env {
            name  = "MC_CONFIG_DIR"
            value = "/tmp/mc"
          }
          volume_mount {
            name       = "tmp"
            mount_path = "/tmp"
          }
          security_context {
            allow_privilege_escalation = false
            read_only_root_filesystem  = true
            capabilities {
              drop = ["ALL"]
            }
          }
        }
        volume {
          name = "policies"
          config_map {
            name = kubernetes_config_map_v1.minio_policies.metadata[0].name
          }
        }
        volume {
          name = "tmp"
          empty_dir {}
        }
      }
    }
  }
  wait_for_completion = true
  timeouts {
    create = "10m"
  }
  depends_on = [kubernetes_stateful_set_v1.minio, kubernetes_network_policy_v1.storage_internal]
}

# Sprint 11: the SOAR's own MinIO identity (soar-responder), in a separate Job so the original bootstrap
# Job is not replaced. Least privilege: config/case-management/minio-policy-soar-responder.json.
resource "kubernetes_job_v1" "minio_soar_bootstrap" {
  metadata {
    name      = "minio-soar-bootstrap"
    namespace = "storage"
    labels    = var.labels
  }
  spec {
    backoff_limit = 6
    template {
      metadata {
        labels = merge(var.labels, { app = "minio-bootstrap" })
      }
      spec {
        restart_policy                  = "OnFailure"
        automount_service_account_token = false
        security_context {
          run_as_non_root = true
          run_as_user     = 65532
          seccomp_profile {
            type = "RuntimeDefault"
          }
        }
        dynamic "init_container" {
          for_each = {
            "1-user"          = ["admin", "user", "add", "lab", "soar-responder", "$(SOAR_SECRET_KEY)"]
            "2-policy"        = ["admin", "policy", "create", "lab", "soar-responder", "/policies/soar-responder.json"]
            "3-policy-attach" = ["admin", "policy", "attach", "lab", "soar-responder", "--user", "soar-responder"]
          }
          content {
            name  = "mc-${init_container.key}"
            image = local.images.minio_client
            args  = init_container.value
            env_from {
              secret_ref {
                name = kubernetes_secret_v1.minio_root.metadata[0].name
              }
            }
            env {
              name  = "MC_CONFIG_DIR"
              value = "/tmp/mc"
            }
            volume_mount {
              name       = "policies"
              mount_path = "/policies"
            }
            volume_mount {
              name       = "tmp"
              mount_path = "/tmp"
            }
            security_context {
              allow_privilege_escalation = false
              read_only_root_filesystem  = true
              capabilities {
                drop = ["ALL"]
              }
            }
          }
        }
        container {
          name  = "mc-done"
          image = local.images.minio_client
          args  = ["admin", "user", "info", "lab", "soar-responder"]
          env_from {
            secret_ref {
              name = kubernetes_secret_v1.minio_root.metadata[0].name
            }
          }
          env {
            name  = "MC_CONFIG_DIR"
            value = "/tmp/mc"
          }
          volume_mount {
            name       = "tmp"
            mount_path = "/tmp"
          }
          security_context {
            allow_privilege_escalation = false
            read_only_root_filesystem  = true
            capabilities {
              drop = ["ALL"]
            }
          }
        }
        volume {
          name = "policies"
          config_map {
            name = kubernetes_config_map_v1.minio_policies.metadata[0].name
          }
        }
        volume {
          name = "tmp"
          empty_dir {}
        }
      }
    }
  }
  wait_for_completion = true
  timeouts {
    create = "10m"
  }
  depends_on = [kubernetes_job_v1.minio_bootstrap]
}

# envs/k8s-baseline denies everything not listed; the bootstrap job must reach the
# MinIO pod inside its own namespace (NetworkPolicies are additive).
resource "kubernetes_network_policy_v1" "storage_internal" {
  metadata {
    name      = "storage-internal"
    namespace = "storage"
    labels    = var.labels
  }
  spec {
    pod_selector {}
    policy_types = ["Ingress", "Egress"]
    ingress {
      from {
        pod_selector {}
      }
    }
    egress {
      to {
        pod_selector {}
      }
      ports {
        protocol = "TCP"
        port     = "9000"
      }
    }
  }
}
