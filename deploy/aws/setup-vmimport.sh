#!/usr/bin/env bash
set -euo pipefail

# Idempotent one-time AWS setup for `deploy/aws/publish-ami.sh`.
# Creates (if missing):
#   1. Encrypted, private S3 staging bucket for raw EBS disk uploads
#   2. AWS VM Import/Export `vmimport` IAM role + least-privilege policy scoped to that bucket
#
# Usage:
#   S3_BUCKET=my-velox-ami-bucket AWS_REGION=us-east-1 ./deploy/aws/setup-vmimport.sh

AWS_REGION="${AWS_REGION:-us-east-1}"
S3_BUCKET="${S3_BUCKET:?Set S3_BUCKET to a globally unique bucket name in ${AWS_REGION}}"

echo "==> Checking AWS credentials..."
ACCOUNT_ID="$(aws sts get-caller-identity --query 'Account' --output text)"
echo "    AWS Account: ${ACCOUNT_ID} | Region: ${AWS_REGION} | Bucket: ${S3_BUCKET}"

echo "==> [1/3] Ensuring private encrypted S3 bucket s3://${S3_BUCKET} exists..."
if aws s3api head-bucket --bucket "${S3_BUCKET}" --region "${AWS_REGION}" 2>/dev/null; then
  echo "    Bucket already exists."
else
  if [[ "${AWS_REGION}" == "us-east-1" ]]; then
    aws s3api create-bucket --bucket "${S3_BUCKET}" --region "${AWS_REGION}" >/dev/null
  else
    aws s3api create-bucket \
      --bucket "${S3_BUCKET}" \
      --region "${AWS_REGION}" \
      --create-bucket-configuration "LocationConstraint=${AWS_REGION}" >/dev/null
  fi
  echo "    Created bucket s3://${S3_BUCKET}."
fi

aws s3api put-public-access-block \
  --bucket "${S3_BUCKET}" \
  --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true

aws s3api put-bucket-encryption \
  --bucket "${S3_BUCKET}" \
  --server-side-encryption-configuration \
    '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'

echo "==> [2/3] Ensuring IAM service role 'vmimport' exists..."
TRUST_POLICY="$(cat <<'EOF'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "Service": "vmie.amazonaws.com" },
      "Action": "sts:AssumeRole",
      "Condition": {
        "StringEquals": { "sts:ExternalId": "vmimport" }
      }
    }
  ]
}
EOF
)"

if aws iam get-role --role-name vmimport >/dev/null 2>&1; then
  echo "    IAM role 'vmimport' already exists."
else
  aws iam create-role \
    --role-name vmimport \
    --assume-role-policy-document "${TRUST_POLICY}" \
    --description "AWS VM Import/Export service role for Velox OS raw EBS snapshot imports" >/dev/null
  echo "    Created IAM role 'vmimport'."
fi

echo "==> [3/3] Attaching least-privilege inline policy scoped to s3://${S3_BUCKET}..."
ROLE_POLICY="$(cat <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:GetBucketLocation",
        "s3:GetObject",
        "s3:ListBucket"
      ],
      "Resource": [
        "arn:aws:s3:::${S3_BUCKET}",
        "arn:aws:s3:::${S3_BUCKET}/*"
      ]
    },
    {
      "Effect": "Allow",
      "Action": [
        "ec2:ModifySnapshotAttribute",
        "ec2:CopySnapshot",
        "ec2:RegisterImage",
        "ec2:Describe*"
      ],
      "Resource": "*"
    }
  ]
}
EOF
)"

aws iam put-role-policy \
  --role-name vmimport \
  --policy-name "velox-vmimport-${S3_BUCKET}" \
  --policy-document "${ROLE_POLICY}"

echo ""
echo "================================================================"
echo "  AWS VMIMPORT PRE-FLIGHT SETUP COMPLETE"
echo "  Now publish Velox OS ARM64 and/or x86_64 AMIs:"
echo "    S3_BUCKET=${S3_BUCKET} AWS_REGION=${AWS_REGION} ./deploy/aws/publish-ami.sh"
echo "    ARCH=x86_64 S3_BUCKET=${S3_BUCKET} AWS_REGION=${AWS_REGION} ./deploy/aws/publish-ami.sh"
echo "================================================================"
