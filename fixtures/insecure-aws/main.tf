# Deliberately Insecure AWS Terraform Fixture for CloudGuard IaC Testing
# WARNING: Contains intentional security misconfigurations. Do NOT deploy.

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

# 1 & 2. Publicly exposed security group with SSH (22) & RDP (3389) open to 0.0.0.0/0
resource "aws_security_group" "bastion_exposed" {
  name        = "cloudguard-demo-bastion-sg"
  description = "Allow SSH and RDP from anywhere"

  ingress {
    description = "Unrestricted SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "Unrestricted RDP"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# 3 & 4. S3 bucket missing public access block and server-side encryption
resource "aws_s3_bucket" "public_data_lake" {
  bucket = "cloudguard-demo-insecure-data-lake"
}

# 5 & 6. RDS instance publicly accessible and unencrypted at rest
resource "aws_db_instance" "legacy_postgres" {
  identifier           = "cloudguard-demo-rds"
  allocated_storage    = 20
  engine               = "postgres"
  engine_version       = "15.4"
  instance_class       = "db.t3.micro"
  username                    = "dbadmin"
  manage_master_user_password = true
  publicly_accessible         = true
  storage_encrypted    = false
  skip_final_snapshot  = true
}

# 7. Unencrypted EBS volume
resource "aws_ebs_volume" "app_scratch" {
  availability_zone = "us-east-1a"
  size              = 40
  encrypted         = false
}

# 8. IAM policy with wildcard administrative permissions (*:*)
resource "aws_iam_policy" "overprivileged_ci" {
  name        = "cloudguard-demo-wildcard-admin"
  description = "Overly permissive policy"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

# 9. Unencrypted CloudWatch Log Group (no kms_key_id)
resource "aws_cloudwatch_log_group" "app_logs" {
  name              = "/aws/cloudguard/demo-app"
  retention_in_days = 7
}
