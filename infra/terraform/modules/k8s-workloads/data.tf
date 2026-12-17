# C-16 PostgreSQL (ns data): synthetic shop database. Logs connections, disconnections,
# authentication failures and DDL to stderr -> container log -> Fluent Bit (LS-11).

resource "kubernetes_secret_v1" "postgres" {
  metadata {
    name      = "postgres"
    namespace = "data"
    labels    = var.labels
  }
  data = {
    POSTGRES_PASSWORD = var.postgres_password
    SHOP_APP_PASSWORD = var.postgres_shop_app_password
  }
}

resource "kubernetes_config_map_v1" "postgres_init" {
  metadata {
    name      = "postgres-init"
    namespace = "data"
    labels    = var.labels
  }
  data = {
    # Runs once, on an empty data directory (official image entrypoint).
    "10-shop.sh" = <<-EOT
      #!/bin/sh
      set -eu
      psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" <<SQL
      CREATE ROLE shop_app LOGIN PASSWORD '$SHOP_APP_PASSWORD';
      CREATE DATABASE shop OWNER shop_app;
      SQL
      psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname shop <<SQL
      SET ROLE shop_app;
      CREATE TABLE customers (id serial PRIMARY KEY, name text NOT NULL, email text NOT NULL, created_at timestamptz DEFAULT now());
      CREATE TABLE orders (id serial PRIMARY KEY, customer_id int REFERENCES customers(id), total_cents int NOT NULL, created_at timestamptz DEFAULT now());
      INSERT INTO customers (name, email)
        SELECT 'Customer ' || g, 'customer' || g || '@example.invalid' FROM generate_series(1, 200) AS g;
      SQL
    EOT
  }
}

resource "kubernetes_service_v1" "postgres" {
  metadata {
    name      = "postgres"
    namespace = "data"
    labels    = var.labels
  }
  spec {
    selector = { app = "postgres" }
    type     = "NodePort"
    port {
      name        = "postgres"
      port        = 5432
      target_port = 5432
      node_port   = 30432 # lab subnet only (ufw on vm-k3s + NetworkPolicy postgres-ingress)
    }
  }
}

resource "kubernetes_stateful_set_v1" "postgres" {
  metadata {
    name      = "postgres"
    namespace = "data"
    labels    = merge(var.labels, { app = "postgres" })
  }
  spec {
    service_name = "postgres"
    replicas     = 1
    selector {
      match_labels = { app = "postgres" }
    }
    template {
      metadata {
        labels = merge(var.labels, { app = "postgres" })
      }
      spec {
        automount_service_account_token = false
        security_context {
          run_as_non_root = true
          run_as_user     = 70 # postgres user of the alpine image
          fs_group        = 70
          seccomp_profile {
            type = "RuntimeDefault"
          }
        }
        container {
          name  = "postgres"
          image = local.images.postgres
          args = [
            "-c", "log_connections=on",
            "-c", "log_disconnections=on",
            "-c", "log_statement=ddl",
            "-c", "log_line_prefix=%m [%p] user=%u db=%d client=%h ",
            "-c", "password_encryption=scram-sha-256",
          ]
          env {
            name  = "PGDATA"
            value = "/var/lib/postgresql/data/pgdata"
          }
          env_from {
            secret_ref {
              name = kubernetes_secret_v1.postgres.metadata[0].name
            }
          }
          port {
            container_port = 5432
          }
          volume_mount {
            name       = "data"
            mount_path = "/var/lib/postgresql/data"
          }
          volume_mount {
            name       = "init"
            mount_path = "/docker-entrypoint-initdb.d"
          }
          volume_mount {
            name       = "run"
            mount_path = "/var/run/postgresql"
          }
          volume_mount {
            name       = "tmp"
            mount_path = "/tmp"
          }
          readiness_probe {
            exec {
              command = ["pg_isready", "-U", "postgres"]
            }
            period_seconds = 15
          }
          resources {
            requests = { cpu = "50m", memory = "128Mi" }
            limits   = { memory = "320Mi" }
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
          name = "init"
          config_map {
            name         = kubernetes_config_map_v1.postgres_init.metadata[0].name
            default_mode = "0555"
          }
        }
        volume {
          name = "run"
          empty_dir {}
        }
        volume {
          name = "tmp"
          empty_dir {}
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
