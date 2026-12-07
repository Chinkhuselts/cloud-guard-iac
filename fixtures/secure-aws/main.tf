# Hardened AWS Terraform Reference Fixture for CloudGuard IaC Testing

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

resource "aws_kms_key" "infra_cmk" {
  description             = "Customer managed KMS key for CloudGuard reference stack"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

resource "aws_security_group" "private_app_sg" {
  name        = "cloudguard-secure-app-sg"
  description = "Restricted internal application ingress"

  ingress {
    description = "HTTPS from corporate VPN CIDR only"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.20.0.0/16"]
  }

  egress {
    description = "Restricted outbound HTTPS to internal subnet"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.20.0.0/16"]
  }
}

resource "aws_s3_bucket" "secure_archive" {
  bucket = "cloudguard-secure-encrypted-archive"
}

resource "aws_s3_bucket_public_access_block" "secure_archive_block" {
  bucket                  = aws_s3_bucket.secure_archive.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "secure_archive_sse" {
  bucket = aws_s3_bucket.secure_archive.id

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.infra_cmk.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_versioning" "secure_archive_versioning" {
  bucket = aws_s3_bucket.secure_archive.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_db_instance" "secure_postgres" {
  identifier                      = "cloudguard-secure-rds"
  allocated_storage               = 20
  engine                          = "postgres"
  engine_version                  = "15.4"
  instance_class                  = "db.t3.micro"
  username                        = "app_readonly"
  manage_master_user_password     = true
  publicly_accessible             = false
  storage_encrypted               = true
  kms_key_id                      = aws_kms_key.infra_cmk.arn
  auto_minor_version_upgrade      = true
  copy_tags_to_snapshot           = true
  deletion_protection             = true
  iam_database_authentication_enabled = true
  backup_retention_period         = 7
}

resource "aws_ebs_volume" "secure_data" {
  availability_zone = "us-east-1a"
  size              = 40
  encrypted         = true
  kms_key_id        = aws_kms_key.infra_cmk.arn
}

resource "aws_iam_policy" "scoped_s3_read" {
  name        = "cloudguard-scoped-s3-read"
  description = "Least-privilege read access to secure archive bucket"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = ["${aws_s3_bucket.secure_archive.arn}/*"]
      }
    ]
  })
}

resource "aws_cloudwatch_log_group" "secure_logs" {
  name              = "/aws/cloudguard/secure-app"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.infra_cmk.arn
}
