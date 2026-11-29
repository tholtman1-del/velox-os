# Velox OS v0.5.0 — AWS AMI Self-Import Guide

Pre-built **Velox OS v0.5.0** UEFI raw disk images (ARM64 Graviton & x86_64) are hosted directly on [**GitHub Releases**](https://github.com/tholtman1-del/velox-os/releases/tag/v0.5.0) (~5 MB compressed) so you can import a private **HVM + UEFI + ENA + IMDSv2** AMI into **any AWS region** in ~1 minute without building locally.

## 1. Download & Import Into Your AWS Account (~1 Minute)

Works from macOS, Linux, or directly inside **AWS CloudShell**:

```bash
# 1. Download & decompress the pre-built ARM64 Graviton image (5.4 MB -> 64 MiB raw UEFI disk)
#    (For Intel/AMD x86_64, replace arm64 with x86_64)
curl -fSL https://github.com/tholtman1-del/velox-os/releases/download/v0.5.0/velox-os-v0.5.0-arm64.raw.gz \
  | gunzip > velox-arm64.raw

# 2. One-time AWS setup (private encrypted S3 staging bucket + vmimport IAM role)
S3_BUCKET=my-velox-staging-bucket AWS_REGION=us-east-1 ./deploy/aws/setup-vmimport.sh

# 3. Import as a private UEFI ENA IMDSv2 AMI (auto-deletes the temporary S3 staging object afterward)
DISK_IMG=./velox-arm64.raw S3_BUCKET=my-velox-staging-bucket AWS_REGION=us-east-1 \
  ./deploy/aws/publish-ami.sh
```

> **Hardware `DRV_MODE` XDP Note:** Native AWS ENA driver-mode XDP requires at least 2 ENA hardware queues (`2 * queues <= max_num_io_queues`). On **ARM64 Graviton**, 2-vCPU instances (`t4g.small`, `c7g.large`, `c7gn.large`) activate hardware `DRV_MODE` automatically (`MTU 3400`, `TCP MSS 3360`). On **Intel x86_64** (`c7i`), use 4+ vCPUs (`c7i.xlarge`) for hardware `DRV_MODE` (2-vCPU `c7i.large` falls back automatically to `SKB_MODE`).

## 2. Verified SHA-256 Digests (`v0.5.0`)

| Artifact | Size | SHA-256 |
| :--- | :--- | :--- |
| `velox-os-v0.5.0-arm64.raw.gz` | `5.4 MB` | `4e037fa6b0dd63d158de545c2c301dfda801aa744b7dd77eefa1b128fb2dd0da` |
| `velox-os-v0.5.0-x86_64.raw.gz` | `5.0 MB` | `0489ff0404a5ced347e7320c6fb3fc3ee729bc88a2b373da0e7f0ff9f501e481` |
| `velox-arm64.raw` *(decompressed)* | `64 MiB` | `f8f4cb49b7518d6d5b9bed09dacfad14335693d24a647c5cafdfe95eb6173978` |
| `velox-x86_64.raw` *(decompressed)* | `64 MiB` | `a1088bdd71a5518a897d0bcd110d02627570ec0d18dc55e38337d578042a899b` |

- Full CycloneDX 1.5 SBOM (77 components): [`marketplace/sbom-velox-os-v0.5.0.cdx.json`](marketplace/sbom-velox-os-v0.5.0.cdx.json)

## 3. Deploy a 2-AZ High-Availability VPC

### Option 1 — Terraform (Auto-Discovers Your Imported AMI)

```bash
cd deploy/aws/terraform
terraform init
terraform apply \
  -var="aws_region=us-east-1" \
  -var="api_token=$(openssl rand -hex 24)"
```

*(For x86_64, pass `-var="ami_arch=x86_64" -var="instance_type=c7i.xlarge"`.)*

### Option 2 — 1-Click CloudFormation 2-AZ HA VPC

```bash
aws cloudformation deploy \
  --region us-east-1 \
  --stack-name velox-os-ha \
  --template-file deploy/aws/cloudformation/velox-os-ha-vpc.yaml \
  --capabilities CAPABILITY_IAM \
  --parameter-overrides \
    VeloxAmiId=ami-xxxxxxxxxxxxxxxxx \
    InstanceType=c7gn.large \
    ApiToken="$(openssl rand -hex 24)"
```
