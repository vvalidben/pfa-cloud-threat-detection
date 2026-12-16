# ---------------------------------------------------------------------------
# Service accounts (architecture §5.3 / §5.4)
# ---------------------------------------------------------------------------
resource "kubernetes_service_account_v1" "shop_api" {
  metadata {
    name      = "shop-api"
    namespace = kubernetes_namespace_v1.ns["shop"].metadata[0].name
    labels    = var.labels
  }
  automount_service_account_token = false # the app needs no K8s API access
}

resource "kubernetes_service_account_v1" "ci_runner" {
  metadata {
    name      = "ci-runner"
    namespace = kubernetes_namespace_v1.ns["ci"].metadata[0].name
    labels    = var.labels
  }
  automount_service_account_token = true
}

resource "kubernetes_service_account_v1" "soar_responder" {
  metadata {
    name      = "soar-responder"
    namespace = kubernetes_namespace_v1.ns["soar"].metadata[0].name
    labels    = var.labels
  }
  # n8n receives a short-lived token through the TokenRequest API (<= 24 h).
  automount_service_account_token = false
}

resource "kubernetes_service_account_v1" "cspm_reader" {
  metadata {
    name      = "cspm-reader"
    namespace = kubernetes_namespace_v1.ns["security"].metadata[0].name
    labels    = var.labels
  }
  automount_service_account_token = true
}

# ---------------------------------------------------------------------------
# SOAR containment: least privilege, only in allow-listed namespaces (SC-12, SC-62)
# ---------------------------------------------------------------------------
resource "kubernetes_cluster_role_v1" "soar_containment" {
  metadata {
    name   = "pfa-soar-containment"
    labels = var.labels
  }
  rule {
    api_groups = ["networking.k8s.io"]
    resources  = ["networkpolicies"]
    verbs      = ["get", "list", "create", "update", "patch", "delete"]
  }
  rule {
    api_groups = ["apps"]
    resources  = ["deployments", "statefulsets", "replicasets"]
    verbs      = ["get", "list"]
  }
  rule {
    api_groups = ["apps"]
    resources  = ["deployments/scale", "statefulsets/scale"]
    verbs      = ["get", "update", "patch"]
  }
  rule {
    api_groups = [""]
    resources  = ["pods", "pods/log"]
    verbs      = ["get", "list"] # evidence capture before containment (SC-66)
  }
}

# RoleBindings (not a ClusterRoleBinding): the rights exist only in these namespaces.
resource "kubernetes_role_binding_v1" "soar_containment" {
  for_each = toset(var.containment_namespaces)

  metadata {
    name      = "pfa-soar-containment"
    namespace = kubernetes_namespace_v1.ns[each.key].metadata[0].name
    labels    = var.labels
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = kubernetes_cluster_role_v1.soar_containment.metadata[0].name
  }
  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account_v1.soar_responder.metadata[0].name
    namespace = kubernetes_service_account_v1.soar_responder.metadata[0].namespace
  }
}

# ---------------------------------------------------------------------------
# CSPM reader: cluster-wide read-only, explicitly WITHOUT secrets
# ---------------------------------------------------------------------------
resource "kubernetes_cluster_role_v1" "cspm_reader" {
  metadata {
    name   = "pfa-cspm-reader"
    labels = var.labels
  }
  rule {
    api_groups = [""]
    resources  = ["pods", "services", "serviceaccounts", "namespaces", "nodes", "configmaps", "persistentvolumes", "persistentvolumeclaims", "endpoints"]
    verbs      = ["get", "list", "watch"]
  }
  rule {
    api_groups = ["apps", "batch"]
    resources  = ["deployments", "daemonsets", "statefulsets", "replicasets", "jobs", "cronjobs"]
    verbs      = ["get", "list", "watch"]
  }
  rule {
    api_groups = ["rbac.authorization.k8s.io"]
    resources  = ["roles", "rolebindings", "clusterroles", "clusterrolebindings"]
    verbs      = ["get", "list", "watch"]
  }
  rule {
    api_groups = ["networking.k8s.io", "policy", "admissionregistration.k8s.io"]
    resources  = ["networkpolicies", "poddisruptionbudgets", "validatingwebhookconfigurations", "mutatingwebhookconfigurations"]
    verbs      = ["get", "list", "watch"]
  }
}

resource "kubernetes_cluster_role_binding_v1" "cspm_reader" {
  metadata {
    name   = "pfa-cspm-reader"
    labels = var.labels
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = kubernetes_cluster_role_v1.cspm_reader.metadata[0].name
  }
  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account_v1.cspm_reader.metadata[0].name
    namespace = kubernetes_service_account_v1.cspm_reader.metadata[0].namespace
  }
}

# ---------------------------------------------------------------------------
# Logging probe (Sprint 4): low-privilege identity for benign audit test events.
# Allowed: read ONE canary ConfigMap. Anything else (e.g. secrets) → 403 in the
# audit log, which the verification script also expects to find.
# ---------------------------------------------------------------------------
resource "kubernetes_service_account_v1" "logging_probe" {
  metadata {
    name      = "logging-probe"
    namespace = kubernetes_namespace_v1.ns["security"].metadata[0].name
    labels    = var.labels
  }
  automount_service_account_token = false
}

resource "kubernetes_config_map_v1" "audit_canary" {
  metadata {
    name      = "audit-canary"
    namespace = kubernetes_namespace_v1.ns["security"].metadata[0].name
    labels    = var.labels
  }
  data = {
    purpose = "Benign object read by the logging probe to verify Kubernetes audit logging."
  }
}

resource "kubernetes_role_v1" "logging_probe" {
  metadata {
    name      = "logging-probe"
    namespace = kubernetes_namespace_v1.ns["security"].metadata[0].name
    labels    = var.labels
  }
  rule {
    api_groups     = [""]
    resources      = ["configmaps"]
    resource_names = [kubernetes_config_map_v1.audit_canary.metadata[0].name]
    verbs          = ["get"]
  }
}

resource "kubernetes_role_binding_v1" "logging_probe" {
  metadata {
    name      = "logging-probe"
    namespace = kubernetes_namespace_v1.ns["security"].metadata[0].name
    labels    = var.labels
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role_v1.logging_probe.metadata[0].name
  }
  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account_v1.logging_probe.metadata[0].name
    namespace = kubernetes_service_account_v1.logging_probe.metadata[0].namespace
  }
}

# ---------------------------------------------------------------------------
# DELIBERATE WEAKNESS V-03: over-privileged CI identity (only when enabled)
# Enables TM-01/TM-02 scenarios: cross-namespace secret theft, privileged pods,
# and escalation through 'bind' on clusterroles (DET-05/06/07/08/19).
# ---------------------------------------------------------------------------
resource "kubernetes_cluster_role_v1" "ci_overprivileged" {
  count = var.deliberate_weaknesses ? 1 : 0

  metadata {
    name   = "pfa-ci-overprivileged"
    labels = merge(var.labels, { "pfa.lab/deliberate-weakness" = "V-03" })
  }
  rule {
    api_groups = [""]
    resources  = ["secrets", "configmaps"]
    verbs      = ["get", "list", "watch"]
  }
  rule {
    api_groups = [""]
    resources  = ["pods", "pods/exec"]
    verbs      = ["get", "list", "create", "delete"]
  }
  rule {
    api_groups = ["rbac.authorization.k8s.io"]
    resources  = ["rolebindings", "clusterrolebindings"]
    verbs      = ["get", "list", "create"]
  }
  rule {
    api_groups = ["rbac.authorization.k8s.io"]
    resources  = ["clusterroles"]
    verbs      = ["bind"]
  }
}

resource "kubernetes_cluster_role_binding_v1" "ci_overprivileged" {
  count = var.deliberate_weaknesses ? 1 : 0

  metadata {
    name   = "pfa-ci-overprivileged"
    labels = merge(var.labels, { "pfa.lab/deliberate-weakness" = "V-03" })
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = kubernetes_cluster_role_v1.ci_overprivileged[0].metadata[0].name
  }
  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account_v1.ci_runner.metadata[0].name
    namespace = kubernetes_service_account_v1.ci_runner.metadata[0].namespace
  }
}
