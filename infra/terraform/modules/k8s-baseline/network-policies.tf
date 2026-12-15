# NetworkPolicies are the in-cluster "security groups" (SC-34, flow matrix F14/F15).
# k3s enforces them with its embedded network-policy controller.

locals {
  isolated_namespaces = ["shop", "ci", "data", "storage"]
}

# 1. Default deny ingress AND egress in every workload namespace (private by default).
resource "kubernetes_network_policy_v1" "default_deny" {
  for_each = toset(local.isolated_namespaces)

  metadata {
    name      = "default-deny-all"
    namespace = kubernetes_namespace_v1.ns[each.key].metadata[0].name
    labels    = var.labels
  }
  spec {
    pod_selector {}
    policy_types = ["Ingress", "Egress"]
  }
}

# 2. DNS egress to CoreDNS only.
resource "kubernetes_network_policy_v1" "allow_dns" {
  for_each = toset(local.isolated_namespaces)

  metadata {
    name      = "allow-dns-egress"
    namespace = kubernetes_namespace_v1.ns[each.key].metadata[0].name
    labels    = var.labels
  }
  spec {
    pod_selector {}
    policy_types = ["Egress"]
    egress {
      to {
        namespace_selector {
          match_labels = { "kubernetes.io/metadata.name" = "kube-system" }
        }
        pod_selector {
          match_labels = { "k8s-app" = "kube-dns" }
        }
      }
      ports {
        protocol = "UDP"
        port     = "53"
      }
      ports {
        protocol = "TCP"
        port     = "53"
      }
    }
  }
}

# 3. shop: intra-namespace traffic, egress to PostgreSQL and MinIO only.
resource "kubernetes_network_policy_v1" "shop_app" {
  metadata {
    name      = "shop-app-flows"
    namespace = kubernetes_namespace_v1.ns["shop"].metadata[0].name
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
    }
    egress {
      to {
        namespace_selector {
          match_labels = { "kubernetes.io/metadata.name" = "data" }
        }
      }
      ports {
        protocol = "TCP"
        port     = "5432"
      }
    }
    egress {
      to {
        namespace_selector {
          match_labels = { "kubernetes.io/metadata.name" = "storage" }
        }
      }
      ports {
        protocol = "TCP"
        port     = "9000"
      }
    }
  }
}

# 4. data: PostgreSQL from shop and (deliberately exposed, V-07) from the lab subnet.
resource "kubernetes_network_policy_v1" "data_ingress" {
  metadata {
    name      = "postgres-ingress"
    namespace = kubernetes_namespace_v1.ns["data"].metadata[0].name
    labels    = var.labels
  }
  spec {
    pod_selector {}
    policy_types = ["Ingress"]
    ingress {
      from {
        namespace_selector {
          match_labels = { "kubernetes.io/metadata.name" = "shop" }
        }
      }
      from {
        ip_block {
          cidr = var.lab_cidr
        }
      }
      ports {
        protocol = "TCP"
        port     = "5432"
      }
    }
  }
}

# 5. storage: S3 API from shop and the lab subnet; audit webhook out to Fluent Bit only.
resource "kubernetes_network_policy_v1" "storage_flows" {
  metadata {
    name      = "minio-flows"
    namespace = kubernetes_namespace_v1.ns["storage"].metadata[0].name
    labels    = var.labels
  }
  spec {
    pod_selector {}
    policy_types = ["Ingress", "Egress"]
    ingress {
      from {
        namespace_selector {
          match_labels = { "kubernetes.io/metadata.name" = "shop" }
        }
      }
      from {
        ip_block {
          cidr = var.lab_cidr
        }
      }
      ports {
        protocol = "TCP"
        port     = "9000"
      }
    }
    egress {
      to {
        namespace_selector {
          match_labels = { "kubernetes.io/metadata.name" = "monitoring" }
        }
      }
      ports {
        protocol = "TCP"
        port     = "8888"
      }
    }
  }
}

# 6. ci: may call the Kubernetes API (realistic CI behaviour, needed for V-03 scenarios).
resource "kubernetes_network_policy_v1" "ci_api" {
  metadata {
    name      = "ci-to-apiserver"
    namespace = kubernetes_namespace_v1.ns["ci"].metadata[0].name
    labels    = var.labels
  }
  spec {
    pod_selector {}
    policy_types = ["Egress"]
    dynamic "egress" {
      for_each = var.api_server_endpoints
      content {
        to {
          ip_block {
            cidr = egress.value.cidr
          }
        }
        ports {
          protocol = "TCP"
          port     = tostring(egress.value.port)
        }
      }
    }
  }
}
