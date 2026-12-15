module "baseline" {
  source = "../../modules/k8s-baseline"

  deliberate_weaknesses = var.deliberate_weaknesses
  lab_cidr              = var.lab_cidr
  labels                = var.labels
  api_server_endpoints = [
    { cidr = "${var.node_ip}/32", port = 6443 },
    { cidr = "${cidrhost(var.service_cidr, 1)}/32", port = 443 },
  ]
}
