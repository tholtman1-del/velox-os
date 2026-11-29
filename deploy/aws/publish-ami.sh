#!/usr/bin/env bash
set -euo pipefail

# Publishes build/<arch>/velox-<arch>.raw to your AWS account as a private UEFI EBS AMI (arm64 Graviton or x86_64 Intel/AMD).
# Prerequisites: aws CLI authenticated, S3 bucket, and `vmimport` IAM role configured in your AWS account.
# Usage:
#   S3_BUCKET=my-velox-ami-bucket AWS_REGION=us-east-1 ./deploy/aws/publish-ami.sh
#   ARCH=x86_64 S3_BUCKET=my-velox-ami-bucket AWS_REGION=us-east-1 ./deploy/aws/publish-ami.sh

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ARCH="${ARCH:-arm64}"
AWS_REGION="${AWS_REGION:-us-east-1}"
S3_BUCKET="${S3_BUCKET:?Set S3_BUCKET to an S3 bucket in ${AWS_REGION}}"
VERSION="${VERSION:-0.5.0}"
DISK_IMG="${DISK_IMG:-${ROOT_DIR}/build/${ARCH}/velox-${ARCH}.raw}"
S3_KEY="velox-os/velox-${ARCH}-v${VERSION}-$(date +%Y%m%d%H%M%S).raw"
AMI_NAME="${AMI_NAME:-velox-os-v${VERSION}-${ARCH}}"

if [[ ! -f "${DISK_IMG}" ]]; then
  echo "ERROR: Missing ${DISK_IMG}. Download from GitHub Releases or run 'make disk' first." >&2
  exit 1
fi

echo "==> [1/4] Uploading ${DISK_IMG} to s3://${S3_BUCKET}/${S3_KEY} ..."
aws s3 cp "${DISK_IMG}" "s3://${S3_BUCKET}/${S3_KEY}" --region "${AWS_REGION}"

echo "==> [2/4] Starting EC2 EBS import-snapshot..."
IMPORT_TASK_ID="$(aws ec2 import-snapshot \
  --region "${AWS_REGION}" \
  --description "Velox OS v${VERSION} (${ARCH} UEFI XDP NAT + SNI Firewall)" \
  --disk-container "Description=VeloxOS,Format=raw,UserBucket={S3Bucket=${S3_BUCKET},S3Key=${S3_KEY}}" \
  --query 'ImportTaskId' --output text)"
echo "    ImportTaskId: ${IMPORT_TASK_ID}"

echo "==> [3/4] Waiting for snapshot import to complete..."
while true; do
  STATUS_JSON="$(aws ec2 describe-import-snapshot-tasks \
    --region "${AWS_REGION}" \
    --import-task-ids "${IMPORT_TASK_ID}" \
    --query 'ImportSnapshotTasks[0].SnapshotTaskDetail' --output json)"
  STATUS="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("Status",""))' "${STATUS_JSON}")"
  PROGRESS="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("Progress","0"))' "${STATUS_JSON}")"
  echo "    status=${STATUS} progress=${PROGRESS}%"
  if [[ "${STATUS}" == "completed" ]]; then
    SNAPSHOT_ID="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["SnapshotId"])' "${STATUS_JSON}")"
    break
  elif [[ "${STATUS}" == "deleted" || "${STATUS}" == "deleting" ]]; then
    echo "ERROR: Snapshot import failed: ${STATUS_JSON}" >&2
    exit 1
  fi
  sleep 10
done
echo "    SnapshotId: ${SNAPSHOT_ID}"
aws s3 rm "s3://${S3_BUCKET}/${S3_KEY}" --region "${AWS_REGION}" >/dev/null 2>&1 || true

echo "==> [4/4] Registering HVM UEFI ENA-enabled IMDSv2 AMI (${AMI_NAME})..."
AMI_ID="$(aws ec2 register-image \
  --region "${AWS_REGION}" \
  --name "${AMI_NAME}" \
  --description "Velox OS v${VERSION} - Hyper-stripped Rust + XDP NAT Gateway, TLS SNI/DNS Egress Firewall & WireGuard" \
  --architecture "${ARCH}" \
  --virtualization-type hvm \
  --root-device-name /dev/xvda \
  --ena-support \
  --boot-mode uefi \
  --imds-support v2.0 \
  --block-device-mappings "DeviceName=/dev/xvda,Ebs={SnapshotId=${SNAPSHOT_ID},VolumeSize=1,VolumeType=gp3,DeleteOnTermination=true}" \
  --query 'ImageId' --output text)"

echo ""
echo "================================================================"
echo "  VELOX OS AMI REGISTERED SUCCESSFULLY"
echo "  Region:     ${AWS_REGION}"
echo "  AMI ID:     ${AMI_ID}"
echo "  Snapshot:   ${SNAPSHOT_ID}"
echo "================================================================"
echo "Next: deploy with Terraform:"
echo "  cd deploy/aws/terraform && terraform init && terraform apply -var=\"velox_ami_id=${AMI_ID}\""
