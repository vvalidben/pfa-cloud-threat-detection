# C-13 shop-frontend + shop-api (ns shop) and a benign traffic generator.

resource "kubernetes_secret_v1" "shop_api" {
  metadata {
    name      = "shop-api-s3"
    namespace = "shop"
    labels    = var.labels
  }
  data = {
    S3_ACCESS_KEY = "shop-api" # MinIO user created by storage.tf (minio-bootstrap)
    S3_SECRET_KEY = var.minio_shop_api_secret_key
  }
}

resource "kubernetes_config_map_v1" "shop" {
  metadata {
    name      = "shop-code"
    namespace = "shop"
    labels    = var.labels
  }
  data = {
    "shop_api.py"  = file("${path.module}/files/shop_api.py")
    "traffic.py"   = file("${path.module}/files/traffic.py")
    "default.conf" = file("${path.module}/files/frontend.conf")
    "index.html"   = "<!doctype html><html><head><meta charset=\"utf-8\"><title>PFA Shop</title></head><body><h1>PFA Shop</h1><p>Lab demo shop (fictional).</p></body></html>\n"
  }
}

locals {
  shop_apps = {
    "shop-api" = {
      image   = local.images.python
      command = ["python", "/app/shop_api.py"]
      env = {
        S3_ENDPOINT = "http://minio.storage.svc.cluster.local:9000"
        S3_BUCKET   = "shop-invoices"
      }
      mounts = { "/app/shop_api.py" = "shop_api.py" }
    }
    "shop-frontend" = {
      image   = local.images.nginx
      command = null
      env     = {}
      mounts = {
        "/etc/nginx/conf.d/default.conf"   = "default.conf"
        "/usr/share/nginx/html/index.html" = "index.html"
      }
    }
  }
}

resource "kubernetes_deployment_v1" "shop" {
  for_each = local.shop_apps
  metadata {
    name      = each.key
    namespace = "shop"
    labels    = merge(var.labels, { app = each.key })
  }
  spec {
    replicas = 1
    selector {
      match_labels = { app = each.key }
    }
    template {
      metadata {
        labels = merge(var.labels, { app = each.key })
      }
      spec {
        automount_service_account_token = false
        security_context {
          run_as_non_root = true
          run_as_user     = 10001
          run_as_group    = 10001
          seccomp_profile {
            type = "RuntimeDefault"
          }
        }
        container {
          name    = each.key
          image   = each.value.image
          command = each.value.command
          dynamic "env" {
            for_each = each.value.env
            content {
              name  = env.key
              value = env.value
            }
          }
          dynamic "env_from" {
            for_each = each.key == "shop-api" ? [1] : []
            content {
              secret_ref {
                name = kubernetes_secret_v1.shop_api.metadata[0].name
              }
            }
          }
          port {
            container_port = 8080
          }
          dynamic "volume_mount" {
            for_each = each.value.mounts
            content {
              name       = "code"
              mount_path = volume_mount.key
              sub_path   = volume_mount.value
              read_only  = true
            }
          }
          volume_mount {
            name       = "tmp"
            mount_path = "/tmp"
          }
          readiness_probe {
            http_get {
              path = each.key == "shop-api" ? "/health" : "/"
              port = 8080
            }
            period_seconds = 15
          }
          resources {
            requests = { cpu = "20m", memory = "32Mi" }
            limits   = { memory = "128Mi" }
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
          name = "code"
          config_map {
            name = kubernetes_config_map_v1.shop.metadata[0].name
          }
        }
        volume {
          name = "tmp"
          empty_dir {}
        }
      }
    }
  }
}

resource "kubernetes_service_v1" "shop" {
  for_each = local.shop_apps
  metadata {
    name      = each.key
    namespace = "shop"
    labels    = var.labels
  }
  spec {
    selector = { app = each.key }
    port {
      port        = 8080
      target_port = 8080
    }
  }
}

resource "kubernetes_cron_job_v1" "shop_traffic" {
  metadata {
    name      = "shop-traffic"
    namespace = "shop"
    labels    = var.labels
  }
  spec {
    schedule                      = "*/2 * * * *"
    concurrency_policy            = "Forbid"
    successful_jobs_history_limit = 1
    failed_jobs_history_limit     = 1
    job_template {
      metadata {
        labels = var.labels
      }
      spec {
        backoff_limit = 0
        template {
          metadata {
            labels = merge(var.labels, { app = "shop-traffic" })
          }
          spec {
            restart_policy                  = "Never"
            automount_service_account_token = false
            security_context {
              run_as_non_root = true
              run_as_user     = 10001
              seccomp_profile {
                type = "RuntimeDefault"
              }
            }
            container {
              name    = "traffic"
              image   = local.images.python
              command = ["python", "/app/traffic.py"]
              volume_mount {
                name       = "code"
                mount_path = "/app/traffic.py"
                sub_path   = "traffic.py"
                read_only  = true
              }
              resources {
                requests = { cpu = "10m", memory = "32Mi" }
                limits   = { memory = "64Mi" }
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
              name = "code"
              config_map {
                name = kubernetes_config_map_v1.shop.metadata[0].name
              }
            }
          }
        }
      }
    }
  }
  depends_on = [kubernetes_deployment_v1.shop]
}
