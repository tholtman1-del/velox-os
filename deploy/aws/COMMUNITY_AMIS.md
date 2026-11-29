# Velox OS v0.5.0 — Public AWS Community AMIs

All official **Velox OS v0.5.0** Community AMIs are published from AWS Owner Account **`869390374211`** with **HVM**, **UEFI**, **ENA**, and **IMDSv2 (`v2.0`)** enabled.

## Public AMI Registry (`v0.5.0`)

| AWS Region | Location | ARM64 (AWS Graviton — Recommended) | x86_64 (Intel / AMD) |
| :--- | :--- | :--- | :--- |
| **`us-east-1`** | US East (N. Virginia) | `ami-0db579f001bb8f3aa` | `ami-015e40f9a593346a9` |
| **`us-west-2`** | US West (Oregon) | `ami-05391d48624bf7564` | `ami-0dfe325a5a75994f6` |
| **`eu-central-1`** | Europe (Frankfurt) | `ami-05296c4a776b2ce28` | `ami-0d8616aa9d875b1e2` |
| **`eu-north-1`** | Europe (Stockholm) | `ami-02bd2a48a8e4a31ab` | `ami-0c38515630c58badd` |

> **Hardware `DRV_MODE` XDP Note:** Native AWS ENA driver-mode XDP requires at least 2 ENA hardware queues (`2 * queues <= max_num_io_queues`). On **ARM64 Graviton**, 2-vCPU instances (`t4g.small`, `c7g.large`, `c7gn.large`) activate hardware `DRV_MODE` automatically (`MTU 3400`, `TCP MSS 3360`). On **Intel x86_64** (`c7i`), use 4+ vCPUs (`c7i.xlarge`) for hardware `DRV_MODE` (2-vCPU `c7i.large` falls back automatically to `SKB_MODE`).

## Verified Disk SHA-256 Digests (`v0.5.0`)

- `velox-arm64.raw` (`64 MiB`): `f8f4cb49b7518d6d5b9bed09dacfad14335693d24a647c5cafdfe95eb6173978`
- `velox-x86_64.raw` (`64 MiB`): `a1088bdd71a5518a897d0bcd110d02627570ec0d18dc55e38337d578042a899b`
- Full CycloneDX 1.5 SBOM (77 components): [`marketplace/sbom-velox-os-v0.5.0.cdx.json`](marketplace/sbom-velox-os-v0.5.0.cdx.json)

## 1-Command Quick Launch

### Option 1 — Terraform 2-AZ HA VPC (Auto-Discovers Latest Community AMI)

```bash
cd deploy/aws/terraform
terraform init
terraform apply \
  -var="aws_region=us-east-1" \
  -var="api_token=$(openssl rand -hex 24)"
```

*(Works in `us-east-1`, `us-west-2`, `eu-central-1`, or `eu-north-1` — pass `-var="ami_arch=x86_64" -var="instance_type=c7i.xlarge"` for x86_64.)*

### Option 2 — 1-Click CloudFormation 2-AZ HA VPC

```bash
aws cloudformation deploy \
  --region us-east-1 \
  --stack-name velox-os-ha \
  --template-file deploy/aws/cloudformation/velox-os-ha-vpc.yaml \
  --capabilities CAPABILITY_IAM \
  --parameter-overrides \
    VeloxAmiId=ami-0db579f001bb8f3aa \
    InstanceType=c7gn.large \
    ApiToken="$(openssl rand -hex 24)"
```

### Option 3 — CLI Lookup by Owner & Name

```bash
aws ec2 describe-images \
  --region us-east-1 \
  --owners 869390374211 \
  --filters "Name=name,Values=velox-os-v0.5.0-*" \
  --query 'Images[].[Name,ImageId,Architecture,BootMode,Public]' \
  --output table
```
