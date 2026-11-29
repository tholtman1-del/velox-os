# Velox OS — AWS Marketplace Launch & Security Checklist

Follow this step-by-step checklist to take **`velox-os`** from your local build to a live, hourly-billed AWS Marketplace AMI product.

---

## 1. Seller Account & Legal Verification (Do This Early — Free)

- [ ] Create a **dedicated AWS account** strictly as your AWS Marketplace Seller-of-Record account (separate from dev/personal workloads).
- [ ] Register in the **AWS Marketplace Management Portal** (`https://aws.amazon.com/marketplace/management`).
- [ ] Confirm your residency or incorporated entity (sole proprietorship / LLC / company) is in an **eligible paid-product jurisdiction** (US, UK, EU, CH, NO, AU, NZ, JP, KR, SG, HK, AE, BH, QA, IL, CO).
- [ ] Complete Tax Interview (**W-9** for US, **W-8BEN / W-8BEN-E** outside US) + USD payout bank account + **KYC** verification.
  - *Tip:* Legal name, address, and punctuation must match **character-for-character** across AWS, tax forms, and bank statements. If registering an LLC, upload a recent (<180 days) Certificate of Good Standing.
- [ ] Publish a clean product landing page, documentation (`README.md` + `BENCHMARKS.md`), and a real support email (`support@yourdomain.com`).

---

## 2. Build, Import & Real-AWS Benchmark (~$2 Total AWS Spend)

1. Build and verify both ARM64 (Graviton) and x86_64 (Intel/AMD) UEFI EBS images + CycloneDX SBOM:
   ```bash
   make all-multiarch sbom
   make smoke-test vpc-lab test-uefi test-auth-ha test-x86_64
   ```
2. One-time AWS pre-flight setup (private encrypted S3 staging bucket + `vmimport` IAM role), then import `build/arm64/velox-arm64.raw` and/or `build/x86_64/velox-x86_64.raw` as private AMIs:
   ```bash
   S3_BUCKET=your-bucket AWS_REGION=us-east-1 ./deploy/aws/setup-vmimport.sh
   S3_BUCKET=your-bucket AWS_REGION=us-east-1 ./deploy/aws/publish-ami.sh
   ARCH=x86_64 S3_BUCKET=your-bucket AWS_REGION=us-east-1 ./deploy/aws/publish-ami.sh
   ```
3. Launch the 2-AZ HA stack on real AWS Graviton (`c7gn.medium` or `t4g.small`) or x86_64 (`c7i.large`) via **Terraform** (`deploy/aws/terraform/`) or **1-Click CloudFormation** (`deploy/aws/cloudformation/velox-os-ha-vpc.yaml`):
   ```bash
   cd deploy/aws/terraform
   terraform init
   terraform apply \
     -var="velox_ami_id=ami-xxxxxxxx" \
     -var="api_token=replace-with-strong-random-token"
   ```
4. From a test instance in `private_subnet_ids`, run the automated live AWS Nitro verifier:
   ```bash
   VELOX_IP=<velox-private-ip> API_TOKEN=replace-with-strong-random-token ./deploy/aws/marketplace/verify-aws-live.sh
   ```
   This verifies live on AWS Nitro:
   - `xdp_mode: "DRV_MODE"`, `dhcp: true`, `nat_mode: "hairpin"`, `ha.enabled: true`
   - `POST /domains/allow/verify-test.internal` → **401 Unauthorized** without token, **200 OK** with Bearer token (or **403 Forbidden** in read-only mode)
   - `https://api.openai.com` → **ALLOWED + SNAT'd via Elastic IP** vs `https://example.com` → **DROPPED by XDP SNI firewall**
   - Stop Velox Node A in EC2 → confirm Node B automatically executes `ec2:ReplaceRoute` within `<3s` (`velox_ha_failover_active 1` on `/metrics`) and private subnets stay online
   - Run `iperf3` throughput test on `c7gn.xlarge` (comparing Velox OS vs `fck-nat` and AWS NAT Gateway) and update `BENCHMARKS.md` with real AWS Nitro numbers!
5. Destroy test resources (`terraform destroy`) when done.

---

## 3. AWS Marketplace AMI Security Scan & Submission

Because **Velox OS** is an **immutable, zero-shell, zero-package-manager OS** (no SSH daemon, no `apt`/`rpm`):

- [ ] **Open an AWS Marketplace Seller Support ticket before submitting** using the ready-to-send template in [marketplace/AWS_REVIEW_SUPPORT_TICKET.md](marketplace/AWS_REVIEW_SUPPORT_TICKET.md).
- [ ] Attach the generated **CycloneDX 1.5 SBOM** ([marketplace/sbom-velox-os-v0.4.0.cdx.json](marketplace/sbom-velox-os-v0.4.0.cdx.json)) and Security Dossier ([marketplace/SECURITY_AND_SBOM.md](marketplace/SECURITY_AND_SBOM.md)).
- [ ] Copy-paste product metadata, pricing, and usage instructions from [marketplace/LISTING_COPY.md](marketplace/LISTING_COPY.md), attach the 1-Click CloudFormation template ([cloudformation/velox-os-ha-vpc.yaml](cloudformation/velox-os-ha-vpc.yaml)), and export [marketplace/logo.svg](marketplace/logo.svg) to PNG for the portal logo.
- [ ] Confirm all AWS Marketplace AMI baseline rules pass:
  - 64-bit HVM, EBS-backed, `--ena-support`, `--boot-mode uefi`, `--imds-support v2.0`
  - Zero hardcoded passwords, zero baked SSH keys, zero shell history
  - Both `arm64` (Graviton) and `x86_64` (Intel/AMD) UEFI EBS disk variants built & verified (`build/arm64/velox-arm64.raw` and `build/x86_64/velox-x86_64.raw`)
  - Control-plane `:9090` write endpoints locked read-only by default (`HTTP 403`) or guarded by constant-time Bearer token (`HTTP 401`)
- [ ] Set **Pricing** (recommended starting point: **$0.05/hr flat** across `t4g`/`c7g`/`c7gn` families, $0/GB data fee, 7-day free trial) + attach the 1-click CloudFormation / Terraform HA deployment template.
- [ ] Test in **Limited / Private Visibility** first using a second AWS account to confirm subscription, launch, and hourly metering before switching to **Public**.
