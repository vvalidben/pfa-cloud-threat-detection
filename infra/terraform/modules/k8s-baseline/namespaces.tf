locals {
  # Pod Security Admission level per namespace (architecture §5.4).
  namespaces = {
    shop       = { psa = "baseline", zone = "z1" }
    ci         = { psa = var.deliberate_weaknesses ? "privileged" : "baseline", zone = "z1" } # V-04
    data       = { psa = "baseline", zone = "z1" }
    storage    = { psa = "baseline", zone = "z1" }
    monitoring = { psa = "privileged", zone = "z1-sensors" } # Falco needs host access
    security   = { psa = "baseline", zone = "z1" }
    soar       = { psa = "restricted", zone = "z3-identity" }
  }
}

resource "kubernetes_namespace_v1" "ns" {
  for_each = local.namespaces

  metadata {
    name = each.key
    labels = merge(var.labels, {
      "pfa.lab/zone"                               = each.value.zone
      "pod-security.kubernetes.io/enforce"         = each.value.psa
      "pod-security.kubernetes.io/enforce-version" = "latest"
      # Always warn/audit against 'restricted' so weaker namespaces stay visible.
      "pod-security.kubernetes.io/warn"  = "restricted"
      "pod-security.kubernetes.io/audit" = "restricted"
    })
    annotations = each.key == "ci" && var.deliberate_weaknesses ? {
      "pfa.lab/deliberate-weakness" = "V-04: PSA privileged"
    } : {}
  }
}
