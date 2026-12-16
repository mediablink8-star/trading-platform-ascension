# Section 24 Task AB - Audit authority infrastructure definitions (DEFINITIONS ONLY)
#
# §25 provenance: adopted verbatim from
# evidence/section24/section24-ab-infrastructure.tf (commit 7fcb9c6 in
# branch section25/infra), then fixed in §25 for reviewer-5 finding
# F-R5-5. §25 changes: (a) the managed aws_kms_key (P-256) is REMOVED -
# Terraform cannot create an Ed25519 KMS key, so the key is now an
# out-of-band-created Ed25519 key looked up by var.kms_key_id with a
# `check` block asserting ED25519/SIGN_VERIFY; (b) the CloudTrail trail
# bucket gains a delivery policy, versioning, and a COMPLIANCE
# object-lock configuration, and the trail depends on the policy;
# (c) the audit-log bucket policy splits the PutObjectRetention Deny
# from the delete Denies and exempts the service role (role ARN + its
# assumed-role session pattern), s3:PutObjectRetention is added to the
# service role, and the overclaimed "...MFA" statement is replaced by
# a real MFA condition. NOTHING HERE IS PROVISIONED. This file has
# never been applied: no terraform apply was run, no AWS account,
# bucket, key, host or paid resource exists. It is a definition plus a
# deployment plan (see section24-ab-deployment-plan.md), awaiting owner
# decisions D-08 to D-12 and the Section 19-D owner-run checklist.
# Terraform validation status: see evidence/section25/
# s25-infra-terraform-validation.txt (validate/fmt/tflint/checkov).
# `terraform plan` was NOT runnable: no AWS credentials exist in this
# runtime (see s25-infra-environment-probe.txt), so the data sources
# (aws_ami, aws_kms_key, aws_caller_identity) cannot resolve.
#
# DRIFT-1 fix (Section 24-AB): the authority host uses an IAM INSTANCE
# PROFILE (aws_iam_instance_profile) - the service resolves credentials
# via IMDSv2 (see server/src/auditAuthority/imdsCredentials.ts). There
# is NO aws_iam_access_key anywhere in this file, deliberately: a
# long-lived key on the audit host would collapse the credential hygiene
# Architecture 2 was chosen for. If this file is ever adapted to a
# Lightsail host, that change must be recorded as an explicit acceptance
# of long-lived keys, not made silently.
#
# Backend note: Terraform state for the AUDIT account must itself live
# in the audit account (or be owner-held out-of-band). Never store it in
# the trading account, and never commit it: it contains resource IDs
# that map the audit boundary.
#
# Requires: Terraform >= 1.5, AWS provider ~> 5.0. Region, bucket name,
# key alias and host name are variables - the owner supplies them at
# provisioning time (checklist step 1). EU-region prices are UNKNOWN
# until the Pricing Calculator re-run (checklist step 1).

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

# §25: the break-glass role name, derived from its ARN's final path
# segment, for the assumed-role session patterns in the bucket policy
# (aws:PrincipalArn for a role session is the assumed-role ARN, not the
# IAM role ARN). Assumes var.break_glass_role_arn names a ROLE
# (arn:aws:iam::ACCT:role/NAME); if break-glass is ever an IAM user,
# the session pattern is harmlessly non-matching and the user ARN
# itself (listed alongside) still exempts it.
locals {
  break_glass_role_name = element(split("/", var.break_glass_role_arn), length(split("/", var.break_glass_role_arn)) - 1)
}

variable "region" {
  description = "AWS region for the audit account resources. us-east-1 is the costed baseline; the owner may choose an EU region (eu-west-1 / eu-north-1) - re-run the Pricing Calculator first (prices are UNKNOWN for EU regions)."
  type        = string
  default     = "us-east-1"
}

variable "bucket_name" {
  description = "Globally unique S3 bucket name for the audit log. Object Lock MUST be enabled at creation - it cannot be retrofitted reliably."
  type        = string
}

variable "retention_days" {
  description = "COMPLIANCE retention in days (owner decision D-10; suggested starting point 2555 = 7 years). Cannot be shortened after objects are written. No default is safe to invent - the owner must choose."
  type        = number
  validation {
    condition     = var.retention_days >= 1
    error_message = "Retention must be at least 1 day (D-10: the owner chooses the duration; there is no default)."
  }
}

variable "key_alias" {
  description = "KMS key alias for the Ed25519 signing key."
  type        = string
  default     = "alias/audit-authority-signing"
}

variable "host_name" {
  description = "Name tag for the audit authority EC2 host."
  type        = string
  default     = "audit-authority"
}

variable "trading_vm_ip" {
  description = "Public IP (CIDR /32) of the trading VM - the ONLY source allowed to reach the authority on 443."
  type        = string
}

variable "owner_ssh_ip" {
  description = "Owner IP (CIDR /32) allowed SSH access to the authority host."
  type        = string
}

# Kept deliberately, although no Terraform resource consumes it (Caddy
# obtains the certificate on the host in checklist step 8): the
# deployment plan requires the owner to supply it at provisioning time
# and the value must be recorded in the deployment evidence. Removing
# it would silently drop a required provisioning input. tflint flags
# this as terraform_unused_declarations (Warning) - accepted, recorded
# in evidence/section25/s25-infra-terraform-validation.txt. The
# tflint-ignore inline comment was tried and does NOT suppress this
# rule in the bundled ruleset 0.8.0, so it is not faked here.
variable "authority_domain" {
  description = "Hostname the authority answers on (Caddy obtains a Let's Encrypt certificate for it). The trading VM connects over HTTPS only."
  type        = string
}

variable "instance_type" {
  description = "EC2 type. t4g.micro (Arm64) is the recommended baseline; fall back to t3.micro (x86) ONLY if the Bun-on-Arm verification step fails (checklist step 9)."
  type        = string
  default     = "t4g.micro"
}

variable "break_glass_role_arn" {
  description = "ARN of the break-glass role allowed to delete the bucket (with MFA). No default: the owner names it at provisioning."
  type        = string
}

provider "aws" {
  region = var.region
  # This provider block MUST point at the SEPARATE audit account
  # (profile / assumed role supplied by the owner at provisioning).
  # Never point it at the trading account: a bucket in the trading
  # account is not an independent administrative boundary (Section 18-B B2.1).
}

# --- S3: the append-only log. One object per event, COMPLIANCE
# retention, versioning on. No lifecycle rule that could expire objects
# before retention ends. ---
resource "aws_s3_bucket" "audit_log" {
  bucket              = var.bucket_name
  object_lock_enabled = true
  tags                = { Purpose = "audit-authority-log", ManagedBy = "terraform-section24-ab" }
}

resource "aws_s3_bucket_versioning" "audit_log" {
  bucket = aws_s3_bucket.audit_log.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_object_lock_configuration" "audit_log" {
  bucket = aws_s3_bucket.audit_log.id
  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = var.retention_days
    }
  }
  depends_on = [aws_s3_bucket_versioning.audit_log]
}

resource "aws_s3_bucket_public_access_block" "audit_log" {
  bucket                  = aws_s3_bucket.audit_log.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_iam_policy_document" "audit_bucket" {
  # §25 FIX (F-R5-5, defect c): the §24 file denied s3:PutObjectRetention
  # to everyone except break-glass in the SAME statement as the delete
  # denies. The service sends per-object retention headers on every
  # PutObject (server/src/auditAuthority/s3Store.ts:174-180), which
  # requires s3:PutObjectRetention, so the §24 policy plausibly made the
  # authority's first append fail 403. Exempting the service role from
  # that combined statement would also have exempted it from the delete
  # denies, so the statements are SPLIT: deletes/retention-shortening
  # stay denied to everyone except break-glass; PutObjectRetention has
  # its own Deny that exempts break-glass AND the service role.
  #
  # Assumed-role caveat (also §25): aws:PrincipalArn for a role session
  # is the *assumed-role* ARN (arn:aws:sts::ACCT:assumed-role/NAME/SESS),
  # not the IAM role ARN. The §24 exemption (role ARN only) would NOT
  # have matched a break-glass session either. Both exemptions below
  # therefore list the role ARN and the assumed-role session pattern.
  statement {
    sid    = "DenyDeletesExceptBreakGlass"
    effect = "Deny"
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    actions = [
      "s3:DeleteObject",
      "s3:DeleteObjectVersion",
      "s3:BypassGovernanceRetention",
    ]
    resources = ["${aws_s3_bucket.audit_log.arn}/*"]
    condition {
      test     = "ArnNotLike"
      variable = "aws:PrincipalArn"
      values = [
        var.break_glass_role_arn,
        "arn:aws:sts::*:assumed-role/${local.break_glass_role_name}/*",
      ]
    }
  }
  statement {
    sid    = "DenyPutObjectRetentionExceptBreakGlassAndService"
    effect = "Deny"
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    actions   = ["s3:PutObjectRetention"]
    resources = ["${aws_s3_bucket.audit_log.arn}/*"]
    condition {
      test     = "ArnNotLike"
      variable = "aws:PrincipalArn"
      values = [
        var.break_glass_role_arn,
        "arn:aws:sts::*:assumed-role/${local.break_glass_role_name}/*",
        aws_iam_role.service.arn,
        "arn:aws:sts::*:assumed-role/audit-authority-service/*",
      ]
    }
  }
  statement {
    sid    = "DenyBucketDeleteExceptBreakGlass"
    effect = "Deny"
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    actions   = ["s3:DeleteBucket"]
    resources = [aws_s3_bucket.audit_log.arn]
    condition {
      test     = "ArnNotLike"
      variable = "aws:PrincipalArn"
      values = [
        var.break_glass_role_arn,
        "arn:aws:sts::*:assumed-role/${local.break_glass_role_name}/*",
      ]
    }
  }
  # §25 FIX (F-R5-5): the §24 statement was named
  # "...ExceptBreakGlassMFA" but checked only PrincipalArn, not MFA -
  # the name overclaimed. MFA is now a separate, real condition: a
  # break-glass session WITHOUT MFA is denied DeleteBucket even though
  # it is the break-glass principal.
  statement {
    sid    = "DenyBucketDeleteWithoutMFA"
    effect = "Deny"
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    actions   = ["s3:DeleteBucket"]
    resources = [aws_s3_bucket.audit_log.arn]
    condition {
      test     = "ArnLike"
      variable = "aws:PrincipalArn"
      values = [
        var.break_glass_role_arn,
        "arn:aws:sts::*:assumed-role/${local.break_glass_role_name}/*",
      ]
    }
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "audit_log" {
  bucket = aws_s3_bucket.audit_log.id
  policy = data.aws_iam_policy_document.audit_bucket.json
}

# --- KMS: the signing key. ED25519, SIGN_VERIFY. The private key never
# leaves KMS. Rotation = new key, old key stays ENABLED for verification
# (never delete a key that signed accepted events until retention has
# expired AND an independent archive exists). Deletion has a 7-30 day
# pending window (default 30) - a safety property, not a bug.
#
# §25 FIX (F-R5-5, defect a): the §24 file defined an aws_kms_key with
# customer_master_key_spec = "ECC_NIST_P256" while every other part of
# the design requires Ed25519. The AWS provider does NOT expose ED25519
# as a creatable key spec for aws_kms_key, so a managed resource can
# NEVER produce the required key - `terraform apply` on the §24 file
# would silently provision the wrong key type and every receipt would
# fail Ed25519 verification. The managed resource is therefore REMOVED.
# The key MUST be created out-of-band before apply:
#   aws kms create-key --key-spec ED25519 --key-usage SIGN_VERIFY
# and its ID passed as var.kms_key_id. The `check` block below fails
# the plan if the referenced key is not ED25519/SIGN_VERIFY, so a
# wrong key can no longer slip through silently. See also deployment
# plan step 5, which must be followed verbatim (verify the spec before
# use). ---
variable "kms_key_id" {
  description = "ID (or ARN) of the pre-created KMS ED25519 SIGN_VERIFY signing key in the audit account. Created OUT-OF-BAND with: aws kms create-key --key-spec ED25519 --key-usage SIGN_VERIFY. Terraform cannot create an Ed25519 KMS key (the provider exposes no ED25519 spec), so this is a data lookup, not a managed resource. Do NOT substitute a P-256 key."
  type        = string
}

data "aws_kms_key" "signing" {
  key_id = var.kms_key_id
}

check "kms_key_is_ed25519_sign_verify" {
  assert {
    condition     = data.aws_kms_key.signing.customer_master_key_spec == "ED25519"
    error_message = "The audit signing key MUST be Ed25519 (KeySpec ED25519). The referenced key has spec ${data.aws_kms_key.signing.customer_master_key_spec}. Create the key out-of-band with: aws kms create-key --key-spec ED25519 --key-usage SIGN_VERIFY. Do NOT deploy with a P-256 key - receipts signed under the wrong algorithm do not verify against the authority's Ed25519 verification path."
  }
  assert {
    condition     = data.aws_kms_key.signing.key_usage == "SIGN_VERIFY"
    error_message = "The audit signing key MUST have KeyUsage SIGN_VERIFY; the referenced key has ${data.aws_kms_key.signing.key_usage}."
  }
}

resource "aws_kms_alias" "signing" {
  name          = var.key_alias
  target_key_id = data.aws_kms_key.signing.key_id
}

# --- IAM: the audit service role. Least privilege, no console, no
# iam:*, no s3:Delete*, no kms:ScheduleKeyDeletion / DisableKey (those
# belong to the key owner, not the service). Attached via an INSTANCE
# PROFILE - the DRIFT-1 fix: no long-lived access keys exist for this
# role. ---
data "aws_iam_policy_document" "service_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "service" {
  name               = "audit-authority-service"
  assume_role_policy = data.aws_iam_policy_document.service_assume.json
  tags               = { Purpose = "audit-authority-service", ManagedBy = "terraform-section24-ab" }
}

data "aws_iam_policy_document" "service_least" {
  statement {
    sid    = "S3AuditLogLeastPrivilege"
    effect = "Allow"
    actions = [
      "s3:PutObject",
      "s3:GetObject",
      "s3:ListBucket",
      "s3:GetBucketVersioning",
      "s3:GetBucketObjectLockConfiguration",
      "s3:GetObjectRetention",
      # §25 FIX (F-R5-5, defect c): the service sends per-object
      # retention headers on PutObject (s3Store.ts:174-180), which
      # requires s3:PutObjectRetention. The §24 Allow list omitted it
      # while the bucket policy Denied it to the service - the first
      # append would plausibly fail 403. Both sides are now consistent:
      # allowed here, exempted from the Deny (see audit_bucket policy).
      "s3:PutObjectRetention",
    ]
    resources = [aws_s3_bucket.audit_log.arn, "${aws_s3_bucket.audit_log.arn}/*"]
  }
  statement {
    sid       = "KmsSignVerifyOnly"
    effect    = "Allow"
    actions   = ["kms:Sign", "kms:GetPublicKey"]
    resources = [data.aws_kms_key.signing.arn]
  }
  statement {
    sid    = "CloudWatchAgent"
    effect = "Allow"
    actions = [
      "cloudwatch:PutMetricData",
      "logs:CreateLogGroup",
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "service_least" {
  name   = "audit-authority-service-least-privilege"
  role   = aws_iam_role.service.id
  policy = data.aws_iam_policy_document.service_least.json
}

resource "aws_iam_instance_profile" "service" {
  name = "audit-authority-service"
  role = aws_iam_role.service.name
}

# --- EC2: the single-writer host. One instance, one process, supervised
# by systemd. IMDSv2 enforced (http_tokens = required) - the
# instance-profile credential path (DRIFT-1) depends on it, and IMDSv1
# must never be usable. No long-lived AWS credential is ever placed on
# this host.
#
# NOTE: this resource deliberately has NO user_data. Host software
# (Bun, Caddy, chrony, the systemd unit, the root-owned 0600 env file
# with the bearer tokens) is installed by the owner-run checklist steps
# 10-11, not baked into Terraform state. Never put tokens in user data.
# ---
data "aws_ami" "ubuntu_arm" {
  most_recent = true
  owners      = ["099720109477"]
  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd/ubuntu-*-arm64-server-*"]
  }
}

resource "aws_vpc" "audit" {
  cidr_block           = "10.40.0.0/24"
  enable_dns_hostnames = true
  tags                 = { Purpose = "audit-authority-vpc", ManagedBy = "terraform-section24-ab" }
}

resource "aws_subnet" "audit" {
  vpc_id                  = aws_vpc.audit.id
  cidr_block              = "10.40.0.0/24"
  map_public_ip_on_launch = true
  tags                    = { Purpose = "audit-authority-subnet", ManagedBy = "terraform-section24-ab" }
}

resource "aws_internet_gateway" "audit" {
  vpc_id = aws_vpc.audit.id
  tags   = { Purpose = "audit-authority-igw", ManagedBy = "terraform-section24-ab" }
}

resource "aws_route_table" "audit" {
  vpc_id = aws_vpc.audit.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.audit.id
  }
}

resource "aws_route_table_association" "audit" {
  subnet_id      = aws_subnet.audit.id
  route_table_id = aws_route_table.audit.id
}

resource "aws_security_group" "authority" {
  name        = "audit-authority-sg"
  description = "Authority host: 443 from the trading VM only; SSH from the owner only; nothing else inbound."
  vpc_id      = aws_vpc.audit.id

  ingress {
    description = "TLS from the trading VM only"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.trading_vm_ip]
  }
  ingress {
    description = "SSH from the owner only"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.owner_ssh_ip]
  }
  egress {
    description = "Outbound HTTPS to AWS S3/KMS endpoints (and package mirrors)"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  tags = { Purpose = "audit-authority-sg", ManagedBy = "terraform-section24-ab" }
}

resource "aws_instance" "authority" {
  ami                    = data.aws_ami.ubuntu_arm.id
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.audit.id
  vpc_security_group_ids = [aws_security_group.authority.id]
  iam_instance_profile   = aws_iam_instance_profile.service.name
  # Single-writer: exactly ONE instance. Never add a second instance,
  # an ASG, or a load balancer - a second authority process forks the
  # sequence (service.ts single-writer contract, Section 18-B R-1).
  tags = { Name = var.host_name, Purpose = "audit-authority", ManagedBy = "terraform-section24-ab" }

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_size = 20
    volume_type = "gp3"
  }
}

# --- CloudTrail: admin-action audit in the audit account, log-file
# validation on, delivered to a bucket the audit admins cannot modify
# (a second locked bucket; same COMPLIANCE retention). ---
#
# §25 FIX (F-R5-5, defect b): the §24 file created the trail bucket with
# no delivery policy, no versioning, and no object-lock configuration.
# CloudTrail cannot deliver log files to a bucket without a policy
# granting cloudtrail.amazonaws.com s3:PutObject (+ s3:GetBucketAcl),
# so the admin-action audit the deployment contract relies on would
# silently never arrive. All three are added below. ---
resource "aws_s3_bucket" "cloudtrail" {
  bucket              = "${var.bucket_name}-trail"
  object_lock_enabled = true
  tags                = { Purpose = "audit-account-cloudtrail", ManagedBy = "terraform-section24-ab" }
}

resource "aws_s3_bucket_versioning" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_object_lock_configuration" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id
  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = var.retention_days
    }
  }
  depends_on = [aws_s3_bucket_versioning.cloudtrail]
}

resource "aws_s3_bucket_public_access_block" "cloudtrail" {
  bucket                  = aws_s3_bucket.cloudtrail.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# CloudTrail delivery policy (per AWS docs: CloudTrail needs
# s3:GetBucketAcl on the bucket and s3:PutObject on objects, with the
# bucket-owner-full-control ACL condition; scoped to this trail via
# aws:SourceArn so no other trail can write here).
data "aws_iam_policy_document" "cloudtrail_delivery" {
  statement {
    sid    = "CloudTrailAclCheck"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.cloudtrail.arn]
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = ["arn:aws:cloudtrail:${var.region}:${data.aws_caller_identity.current.account_id}:trail/audit-account-trail"]
    }
  }
  statement {
    sid    = "CloudTrailWrite"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.cloudtrail.arn}/*"]
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = ["arn:aws:cloudtrail:${var.region}:${data.aws_caller_identity.current.account_id}:trail/audit-account-trail"]
    }
  }
}

data "aws_caller_identity" "current" {}

resource "aws_s3_bucket_policy" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id
  policy = data.aws_iam_policy_document.cloudtrail_delivery.json
}

resource "aws_cloudtrail" "audit_account" {
  name                          = "audit-account-trail"
  s3_bucket_name                = aws_s3_bucket.cloudtrail.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true
  event_selector {
    read_write_type = "All"
  }
  # The delivery policy must exist before the trail is created, or the
  # first log delivery fails. (§25)
  depends_on = [aws_s3_bucket_policy.cloudtrail]
  tags       = { Purpose = "audit-account-trail", ManagedBy = "terraform-section24-ab" }
}

output "bucket_name" { value = aws_s3_bucket.audit_log.id }
output "kms_key_id" { value = data.aws_kms_key.signing.key_id }
output "kms_key_arn" { value = data.aws_kms_key.signing.arn }
output "instance_id" { value = aws_instance.authority.id }
output "instance_public_ip" { value = aws_instance.authority.public_ip }
output "service_role_arn" { value = aws_iam_role.service.arn }
output "estimated_monthly_usd" {
  description = "Modelled planning cost (Section 18-B B1.5, us-east-1, 1,000 events/day): EC2 $11.38 + KMS $1.45 + S3 ~$0.17 = approx $13.05/month. EU-region prices UNKNOWN until the Pricing Calculator re-run."
  value       = "approx 13.05 (modelled, us-east-1)"
}
