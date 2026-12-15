# Uses the break-glass admin kubeconfig that stays in the management zone (Z0),
# copied from vm-k3s after the k3s install. Never committed (*.kubeconfig, kubeconfig*).
provider "kubernetes" {
  config_path    = pathexpand(var.kubeconfig_path)
  config_context = var.kube_context
}
