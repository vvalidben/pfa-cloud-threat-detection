# C-17 Falco and C-18 Fluent Bit (ns monitoring, PSA privileged: host access needed).
# Both write JSON lines under /var/log/pfa on vm-k3s, where the Wazuh agent reads them
# (config/agents/groups/k3s-node/agent.conf) - collection stays outside the cluster (SC-51).

resource "helm_release" "falco" {
  name       = "falco"
  namespace  = "monitoring"
  repository = local.charts.falco.repository
  chart      = "falco"
  version    = local.charts.falco.version
  timeout    = 600

  values = [yamlencode({
    driver = { kind = "modern_ebpf" } # CO-RE probe in the binary; kernel 6.8 >= 5.8
    # No falcoctl at all: its init container downloads rules + the container plugin at
    # EVERY pod start, so after a restart in run mode (no Internet) Falco could not start
    # (found 2026-12-20). The falco 0.45.2 image already ships falco_rules.yaml and
    # libcontainer.so (+ its config.d entry): use those, pinned with the image.
    falcoctl = { artifact = { install = { enabled = false }, follow = { enabled = false } } }
    falco = {
      json_output                  = true
      json_include_output_property = true
      stdout_output                = { enabled = true }
      file_output                  = { enabled = true, keep_alive = false, filename = "/var/log/pfa/falco.json" }
    }
    mounts = {
      volumes      = [{ name = "pfa-logs", hostPath = { path = "/var/log/pfa", type = "DirectoryOrCreate" } }]
      volumeMounts = [{ name = "pfa-logs", mountPath = "/var/log/pfa" }]
    }
    resources = {
      requests = { cpu = "50m", memory = "128Mi" }
      limits   = { memory = "512Mi" }
    }
    podLabels = var.labels
    # Narrow exceptions for the platform's own, legitimate activity, observed on
    # 2026-12-20 (52 + 13 events in a few minutes): the Wazuh FIM daemon reading
    # /etc/shadow, /etc/sudoers... and Fluent Bit's kubernetes filter calling the API.
    customRules = {
      "pfa-platform-exceptions.yaml" = <<-EOT
        - rule: Read sensitive file untrusted
          exceptions:
            - name: pfa_wazuh_fim
              fields: proc.name
              comps: in
              values: [wazuh-syscheckd]
          override:
            exceptions: append
        - rule: Contact K8S API Server From Container
          exceptions:
            - name: pfa_fluent_bit_metadata
              fields: container.image.repository
              comps: in
              values: [cr.fluentbit.io/fluent/fluent-bit]
          override:
            exceptions: append
      EOT
    }
  })]
}

resource "helm_release" "fluent_bit" {
  name       = "fluent-bit"
  namespace  = "monitoring"
  repository = local.charts.fluent_bit.repository
  chart      = "fluent-bit"
  version    = local.charts.fluent_bit.version
  timeout    = 600

  values = [yamlencode({
    # MinIO audit webhook target (config/collectors/minio/audit-webhook.env, flow F14).
    extraPorts = [{ port = 8888, containerPort = 8888, protocol = "TCP", name = "minio-audit" }]
    resources = {
      requests = { cpu = "20m", memory = "32Mi" }
      limits   = { memory = "128Mi" }
    }
    podLabels = var.labels
    config = {
      service = <<-EOT
        [SERVICE]
            Daemon Off
            Flush 2
            Log_Level warn
            Parsers_File /fluent-bit/etc/parsers.conf
            HTTP_Server On
            HTTP_Listen 0.0.0.0
            HTTP_Port 2020
            Health_Check On
      EOT
      # Workload namespaces only (LS-09/11); the platform's own namespaces would be noise.
      # (LS-08 CoreDNS query logs need the CoreDNS `log` plugin: detection sprint.)
      inputs  = <<-EOT
        [INPUT]
            Name tail
            Path /var/log/containers/*_shop_*.log,/var/log/containers/*_data_*.log,/var/log/containers/*_storage_*.log
            multiline.parser cri
            Tag kube.*
            Mem_Buf_Limit 5MB
            Skip_Long_Lines On
            DB /var/log/pfa/.fluent-bit-tail.db

        [INPUT]
            Name http
            Listen 0.0.0.0
            Port 8888
            Tag minio.audit
      EOT
      filters = <<-EOT
        [FILTER]
            Name kubernetes
            Match kube.*
            Merge_Log On
            Keep_Log Off
            Labels Off
            Annotations Off

        [FILTER]
            # MinIO audit "tags" is an object (erasure-set placement); Falco "tags" is a
            # list of strings (MITRE IDs). Both land in data.tags of the same daily index,
            # so whichever arrives first fixes the mapping and the other is rejected
            # (HTTP 400, found 2026-12-21). Rename MinIO's: nothing dropped, no conflict.
            Name modify
            Match minio*
            Rename tags minio_tags
      EOT
      # One JSON object per line ("plain"), read by the Wazuh agent on vm-k3s.
      outputs = <<-EOT
        [OUTPUT]
            Name file
            Match kube.*
            Path /var/log/pfa
            File containers.json
            Format plain

        [OUTPUT]
            # The http input tags records with the request path (/minio -> "minio"),
            # whatever its Tag option says: match both forms.
            Name file
            Match minio*
            Path /var/log/pfa
            File minio-audit.json
            Format plain
      EOT
    }
  })]
}
