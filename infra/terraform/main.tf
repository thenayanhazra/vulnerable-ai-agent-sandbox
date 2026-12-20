# INTENTIONALLY VULNERABLE Terraform configuration for the Acme FinOps AI Agent Platform.
# DO NOT APPLY TO ANY REAL CLOUD ACCOUNT.
#
# Planted weaknesses (Layer 1):
#   - Publicly readable S3 bucket storing RAG invoice corpus & embeddings
#   - Overly permissive wildcard IAM policy ("Action": "*", "Resource": "*")
#   - Publicly accessible, unencrypted RDS ledger database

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

resource "aws_s3_bucket" "finops_rag_corpus" {
  bucket = "acme-finops-rag-knowledge-public"
  acl    = "public-read"
}

resource "aws_s3_bucket_public_access_block" "finops_rag_corpus_public" {
  bucket                  = aws_s3_bucket.finops_rag_corpus.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_iam_role" "finops_agent_role" {
  name = "acme-finops-llm-agent-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "ec2.amazonaws.com" }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_iam_policy" "finops_agent_wildcard_admin" {
  name        = "acme-finops-agent-wildcard-policy"
  description = "Intentionally over-privileged wildcard policy for sandbox testing"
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

resource "aws_iam_role_policy_attachment" "finops_agent_attach" {
  role       = aws_iam_role.finops_agent_role.name
  policy_arn = aws_iam_policy.finops_agent_wildcard_admin.arn
}

resource "aws_db_instance" "finops_ledger_db" {
  identifier          = "acme-finops-ledger-db"
  engine              = "postgres"
  engine_version      = "16.1"
  instance_class      = "db.t3.medium"
  allocated_storage   = 50
  username            = "finops_admin"
  password            = "AcmeSandboxWeakPass123!"
  storage_encrypted   = false
  publicly_accessible = true
  skip_final_snapshot = true
}
