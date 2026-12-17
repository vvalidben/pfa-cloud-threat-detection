output "endpoints" {
  description = "Lab-side endpoints of the workloads (lab subnet only)."
  value       = module.workloads.endpoints
}

output "images" {
  description = "Pinned images (by digest) and Helm chart versions in use."
  value       = module.workloads.images
}
