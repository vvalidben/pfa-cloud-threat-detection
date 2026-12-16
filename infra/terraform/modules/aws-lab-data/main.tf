terraform {
  required_version = ">= 1.17.0, < 2.0.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.74.0"
    }
  }
}

variable "account_id" {
  type = string
}

variable "name" {
  type    = string
  default = "pfa-lab-data"
}

variable "ssm_prefix" {
  type    = string
  default = "/pfa-lab"
}

variable "access_log_bucket" {
  description = "Bucket receiving S3 server access logs (the private trail bucket). null = disabled."
  type        = string
  default     = null
}

locals {
  bucket = "${var.name}-${var.account_id}"
  # Synthetic, obviously fake content only (TM-03/TM-06 targets).
  objects = {
    "invoices/inv-0001.txt" = "SYNTHETIC invoice 0001 - customer: Test User A - total: 10.00 EUR"
    "invoices/inv-0002.txt" = "SYNTHETIC invoice 0002 - customer: Test User B - total: 25.50 EUR"
    "exports/customers.csv" = "id,name,email\n1,Test User A,user-a@example.invalid\n2,Test User B,user-b@example.invalid\n"
  }
  # Decoys for DET-A6: values are labelled fakes, never real secrets.
  parameters = ["db-password", "api-token", "smtp-password", "backup-key", "jwt-secret"]
}

resource "aws_s3_bucket" "data" {
  bucket        = local.bucket
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "data" {
  bucket = aws_s3_bucket.data.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "data" {
  bucket = aws_s3_bucket.data.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# Storage access logging (free apart from storage; delivered best-effort, typically within hours).
resource "aws_s3_bucket_logging" "data" {
  count         = var.access_log_bucket == null ? 0 : 1
  bucket        = aws_s3_bucket.data.id
  target_bucket = var.access_log_bucket
  target_prefix = "s3-access-logs/lab-data/"
}

resource "aws_s3_object" "synthetic" {
  for_each     = local.objects
  bucket       = aws_s3_bucket.data.id
  key          = each.key
  content      = each.value
  content_type = "text/plain"
}

resource "aws_ssm_parameter" "decoy" {
  for_each = toset(local.parameters)
  name     = "${var.ssm_prefix}/${each.key}"
  type     = "SecureString" # AWS-managed key aws/ssm: no key fee
  tier     = "Standard"     # Standard tier: no parameter fee
  value    = "FAKE-LAB-DECOY-${upper(each.key)}"
}

output "bucket_name" {
  value = aws_s3_bucket.data.id
}

output "bucket_arn" {
  value = aws_s3_bucket.data.arn
}

output "ssm_parameter_arns" {
  value = [for p in aws_ssm_parameter.decoy : p.arn]
}
