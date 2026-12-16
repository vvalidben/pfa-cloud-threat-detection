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

variable "region" {
  type = string
}

variable "operator_names" {
  description = "Human operators (binôme). Console password and MFA are set by each person, never by Terraform."
  type        = list(string)
}

variable "trail_arn" {
  type = string
}

variable "trail_bucket_arn" {
  type = string
}

variable "lab_data_bucket_arn" {
  type = string
}

variable "ssm_prefix" {
  type    = string
  default = "/pfa-lab"
}

variable "deliberate_weaknesses" {
  description = "Give the target identity dev-bob over-broad rights (AWS mirror of V-06)."
  type        = bool
  default     = true
}

locals {
  acct       = var.account_id
  ssm_arn    = "arn:aws:ssm:${var.region}:${local.acct}:parameter${var.ssm_prefix}/*"
  role_trust = "arn:aws:iam::${local.acct}:user/pfa/operators/*"
}

# ---------------------------------------------------------------------------
# Permission boundary: hard ceiling for EVERY identity below (SC-16, TP-15)
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "boundary" {
  statement {
    sid    = "LabScopeCeiling"
    effect = "Allow"
    actions = [
      "iam:*", "sts:*", "s3:*", "cloudtrail:*", "ssm:GetParameter*", "ssm:PutParameter",
      "ssm:DescribeParameters", "ssm:DeleteParameter*", "ssm:AddTagsToResource", "ssm:ListTagsForResource",
      "budgets:ViewBudget", "kms:Decrypt", "kms:DescribeKey", "ec2:DescribeRegions",
    ]
    resources = ["*"]
  }
  statement {
    sid    = "DenyComputeAndPaidServices"
    effect = "Deny"
    actions = [
      "ec2:RunInstances", "ec2:StartInstances", "ec2:CreateNatGateway", "ec2:AllocateAddress",
      "lambda:CreateFunction", "eks:*", "ecs:*", "rds:*", "lightsail:*", "sagemaker:*",
      "elasticbeanstalk:*", "secretsmanager:CreateSecret", "guardduty:*", "kms:CreateKey",
      "cloudtrail:PutEventSelectors", "cloudtrail:PutInsightSelectors",
    ]
    resources = ["*"]
  }
  statement {
    sid         = "OneRegionOnly"
    effect      = "Deny"
    not_actions = ["iam:*", "sts:*", "budgets:*", "s3:ListAllMyBuckets", "cloudtrail:LookupEvents"]
    resources   = ["*"]
    condition {
      test     = "StringNotEquals"
      variable = "aws:RequestedRegion"
      values   = [var.region]
    }
  }
}

resource "aws_iam_policy" "boundary" {
  name        = "PfaLabBoundary"
  path        = "/pfa/"
  description = "Permission boundary for every PFA lab identity: no compute, no paid services, one region."
  policy      = data.aws_iam_policy_document.boundary.json
}

# ---------------------------------------------------------------------------
# Human operators: can only manage their own credentials and assume roles with MFA
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "operators" {
  statement {
    sid       = "AssumeLabRolesWithMfa"
    actions   = ["sts:AssumeRole"]
    resources = [aws_iam_role.lab_admin.arn, aws_iam_role.attack_sim.arn]
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
  }
  statement {
    sid = "ManageOwnCredentials"
    actions = [
      "iam:GetUser", "iam:ChangePassword", "iam:GetLoginProfile", "iam:ListMFADevices",
      "iam:CreateVirtualMFADevice", "iam:EnableMFADevice", "iam:ResyncMFADevice", "iam:ListVirtualMFADevices",
    ]
    resources = [
      "arn:aws:iam::${local.acct}:user/pfa/operators/$${aws:username}",
      "arn:aws:iam::${local.acct}:mfa/$${aws:username}",
    ]
  }
}

resource "aws_iam_group" "operators" {
  name = "pfa-operators"
  path = "/pfa/"
}

resource "aws_iam_group_policy" "operators" {
  name   = "assume-lab-roles-with-mfa"
  group  = aws_iam_group.operators.name
  policy = data.aws_iam_policy_document.operators.json
}

resource "aws_iam_user" "operator" {
  for_each             = toset(var.operator_names)
  name                 = each.key
  path                 = "/pfa/operators/"
  permissions_boundary = aws_iam_policy.boundary.arn
  force_destroy        = true
}

resource "aws_iam_user_group_membership" "operator" {
  for_each = aws_iam_user.operator
  user     = each.value.name
  groups   = [aws_iam_group.operators.name]
}

# ---------------------------------------------------------------------------
# Roles: assumed by operators WITH MFA, 1 h sessions, bounded
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "trust_operators_mfa" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${local.acct}:root"]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:PrincipalArn"
      values   = [local.role_trust]
    }
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
  }
}

resource "aws_iam_role" "lab_admin" {
  name                 = "PfaLabAdmin"
  path                 = "/pfa/"
  assume_role_policy   = data.aws_iam_policy_document.trust_operators_mfa.json
  permissions_boundary = aws_iam_policy.boundary.arn
  max_session_duration = 3600
}

data "aws_iam_policy_document" "lab_admin" {
  statement {
    sid       = "ManageLabIdentities"
    actions   = ["iam:*"]
    resources = ["arn:aws:iam::${local.acct}:user/lab/*", "arn:aws:iam::${local.acct}:policy/lab/*"]
  }
  statement {
    sid       = "ReadIam"
    actions   = ["iam:Get*", "iam:List*", "iam:GenerateCredentialReport", "iam:GenerateServiceLastAccessedDetails"]
    resources = ["*"]
  }
  statement {
    sid       = "ManageLabData"
    actions   = ["s3:*"]
    resources = [var.lab_data_bucket_arn, "${var.lab_data_bucket_arn}/*"]
  }
  statement {
    sid       = "ReadTrail"
    actions   = ["cloudtrail:Get*", "cloudtrail:Describe*", "cloudtrail:List*", "cloudtrail:LookupEvents", "s3:GetObject", "s3:ListBucket"]
    resources = ["*"]
  }
  statement {
    sid = "ReadLoggingConfiguration" # used by scripts/verify-cloud-logging.py
    actions = [
      "s3:GetEncryptionConfiguration", "s3:GetBucketPublicAccessBlock", "s3:GetBucketPolicy",
      "s3:GetLifecycleConfiguration", "s3:GetBucketOwnershipControls", "s3:GetBucketLogging",
      "s3:GetAccountPublicAccessBlock", "s3:ListAllMyBuckets",
    ]
    resources = ["*"]
  }
  statement {
    sid       = "ManageLabParameters"
    actions   = ["ssm:GetParameter*", "ssm:PutParameter", "ssm:DeleteParameter*", "ssm:DescribeParameters"]
    resources = [local.ssm_arn]
  }
  statement {
    sid       = "ViewBudget"
    actions   = ["budgets:ViewBudget"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "lab_admin" {
  name   = "lab-admin"
  role   = aws_iam_role.lab_admin.id
  policy = data.aws_iam_policy_document.lab_admin.json
}

resource "aws_iam_role" "attack_sim" {
  name                 = "PfaAttackSim"
  path                 = "/pfa/"
  assume_role_policy   = data.aws_iam_policy_document.trust_operators_mfa.json
  permissions_boundary = aws_iam_policy.boundary.arn
  max_session_duration = 3600
}

# Stratus Red Team creates and cleans up its own 'stratus-red-team-*' resources.
data "aws_iam_policy_document" "attack_sim" {
  statement {
    sid     = "StratusOwnedResources"
    actions = ["iam:*", "s3:*", "cloudtrail:*"]
    resources = [
      "arn:aws:iam::${local.acct}:user/stratus-red-team*",
      "arn:aws:iam::${local.acct}:role/stratus-red-team*",
      "arn:aws:iam::${local.acct}:policy/stratus-red-team*",
      "arn:aws:s3:::stratus-red-team-*",
      "arn:aws:s3:::stratus-red-team-*/*",
      "arn:aws:cloudtrail:${var.region}:${local.acct}:trail/stratus-red-team*",
    ]
  }
  statement {
    sid       = "StratusSsmParameters"
    actions   = ["ssm:PutParameter", "ssm:GetParameter*", "ssm:DeleteParameter*", "ssm:DescribeParameters"]
    resources = ["arn:aws:ssm:${var.region}:${local.acct}:parameter/*"]
  }
  statement {
    sid       = "Discovery"
    actions   = ["iam:List*", "iam:Get*", "s3:ListAllMyBuckets", "cloudtrail:DescribeTrails", "sts:GetCallerIdentity"]
    resources = ["*"]
  }
  statement {
    sid    = "ProtectTheRealAuditTrail"
    effect = "Deny"
    actions = [
      "cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail",
      "s3:DeleteBucket*", "s3:PutBucketPolicy", "s3:PutLifecycleConfiguration", "s3:DeleteObject*",
    ]
    resources = [var.trail_arn, var.trail_bucket_arn, "${var.trail_bucket_arn}/*"]
  }
}

resource "aws_iam_role_policy" "attack_sim" {
  name   = "attack-simulation"
  role   = aws_iam_role.attack_sim.id
  policy = data.aws_iam_policy_document.attack_sim.json
}

# ---------------------------------------------------------------------------
# Lab identities (/lab/). NO access keys here: keys are created per session
# from the CLI and deleted at the end (cloud-cost-and-teardown.md).
# ---------------------------------------------------------------------------
resource "aws_iam_user" "wazuh_reader" {
  name                 = "wazuh-cloudtrail-reader"
  path                 = "/lab/platform/"
  permissions_boundary = aws_iam_policy.boundary.arn
  force_destroy        = true
}

data "aws_iam_policy_document" "wazuh_reader" {
  statement {
    sid       = "ListTrailPrefix"
    actions   = ["s3:ListBucket"]
    resources = [var.trail_bucket_arn]
    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["AWSLogs/${local.acct}/*", "AWSLogs/${local.acct}", "s3-access-logs/*"]
    }
  }
  statement {
    sid       = "ReadTrailObjects"
    actions   = ["s3:GetObject"]
    resources = ["${var.trail_bucket_arn}/AWSLogs/${local.acct}/*", "${var.trail_bucket_arn}/s3-access-logs/*"]
  }
}

resource "aws_iam_user_policy" "wazuh_reader" {
  name   = "read-cloudtrail-only"
  user   = aws_iam_user.wazuh_reader.name
  policy = data.aws_iam_policy_document.wazuh_reader.json
}

resource "aws_iam_user" "soar_responder" {
  name                 = "soar-responder"
  path                 = "/lab/platform/"
  permissions_boundary = aws_iam_policy.boundary.arn
  force_destroy        = true
}

data "aws_iam_policy_document" "soar_responder" {
  statement {
    sid       = "ContainTargetKeysOnly"
    actions   = ["iam:UpdateAccessKey", "iam:ListAccessKeys", "iam:GetUser"]
    resources = ["arn:aws:iam::${local.acct}:user/lab/targets/*"]
  }
  statement {
    sid       = "RevertLabDataExposure"
    actions   = ["s3:GetBucketPolicy", "s3:DeleteBucketPolicy", "s3:PutBucketPublicAccessBlock", "s3:GetBucketPublicAccessBlock"]
    resources = [var.lab_data_bucket_arn]
  }
}

resource "aws_iam_user_policy" "soar_responder" {
  name   = "containment-only"
  user   = aws_iam_user.soar_responder.name
  policy = data.aws_iam_policy_document.soar_responder.json
}

resource "aws_iam_user" "dev_bob" {
  name                 = "dev-bob"
  path                 = "/lab/targets/"
  permissions_boundary = aws_iam_policy.boundary.arn
  force_destroy        = true
  tags = var.deliberate_weaknesses ? {
    deliberate_weakness = "V-06-aws-mirror"
  } : {}
}

data "aws_iam_policy_document" "dev_bob" {
  statement {
    sid       = "ReadLabData"
    actions   = ["s3:GetObject", "s3:ListBucket"]
    resources = [var.lab_data_bucket_arn, "${var.lab_data_bucket_arn}/*"]
  }
  dynamic "statement" {
    for_each = var.deliberate_weaknesses ? [1] : []
    content {
      sid       = "DeliberatelyOverPrivileged"
      actions   = ["s3:*", "ssm:GetParameter*", "ssm:DescribeParameters", "iam:List*", "iam:Get*"]
      resources = ["*"]
    }
  }
}

resource "aws_iam_user_policy" "dev_bob" {
  name   = "developer"
  user   = aws_iam_user.dev_bob.name
  policy = data.aws_iam_policy_document.dev_bob.json
}

# ---------------------------------------------------------------------------
# Logging probe: dedicated LOW-privilege identity that generates benign, known
# events for scripts/verify-cloud-logging.py (Sprint 4). Everything it is not
# explicitly allowed to do produces an AccessDenied event, which is also useful.
# ---------------------------------------------------------------------------
resource "aws_iam_user" "logging_probe" {
  name                 = "logging-probe"
  path                 = "/lab/probes/"
  permissions_boundary = aws_iam_policy.boundary.arn
  force_destroy        = true
}

data "aws_iam_policy_document" "logging_probe" {
  statement {
    sid       = "Self"
    actions   = ["iam:GetUser"]
    resources = ["arn:aws:iam::${local.acct}:user/lab/probes/logging-probe"]
  }
  statement {
    sid       = "Identity"
    actions   = ["sts:GetCallerIdentity"]
    resources = ["*"]
  }
  statement {
    sid       = "BucketLevel"
    actions   = ["s3:GetBucketLocation", "s3:ListBucket"]
    resources = [var.lab_data_bucket_arn]
  }
  statement {
    sid       = "CanaryObjectsOnly"
    actions   = ["s3:PutObject", "s3:GetObject", "s3:DeleteObject"]
    resources = ["${var.lab_data_bucket_arn}/canary/*"]
  }
}

resource "aws_iam_user_policy" "logging_probe" {
  name   = "logging-probe"
  user   = aws_iam_user.logging_probe.name
  policy = data.aws_iam_policy_document.logging_probe.json
}

output "boundary_arn" {
  value = aws_iam_policy.boundary.arn
}

output "role_arns" {
  value = {
    lab_admin  = aws_iam_role.lab_admin.arn
    attack_sim = aws_iam_role.attack_sim.arn
  }
}

output "lab_users" {
  value = {
    wazuh_reader   = aws_iam_user.wazuh_reader.arn
    soar_responder = aws_iam_user.soar_responder.arn
    dev_bob        = aws_iam_user.dev_bob.arn
    logging_probe  = aws_iam_user.logging_probe.arn
  }
}
