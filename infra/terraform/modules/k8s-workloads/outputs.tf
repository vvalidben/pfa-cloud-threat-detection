output "endpoints" {
  value = {
    minio_s3 = "http://10.10.10.30:30900"
    postgres = "10.10.10.30:30432"
    shop     = "shop-frontend.shop.svc.cluster.local:8080 (ClusterIP)"
  }
}

output "images" {
  value = {
    images = local.images
    charts = { for k, v in local.charts : k => v.version }
  }
}
