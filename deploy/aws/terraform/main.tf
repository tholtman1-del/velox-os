terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

data "aws_availability_zones" "available" {
  state         = "available"
  exclude_names = ["us-east-1e"] # Legacy AZ without AWS Graviton (c7g/c7gn/t4g) support
}

data "aws_ami" "velox" {
  count       = var.velox_ami_id == "" ? 1 : 0
  most_recent = true
  owners      = [var.velox_ami_owner]

  filter {
    name   = "name"
    values = ["velox-os-v*-${var.ami_arch}"]
  }
  filter {
    name   = "architecture"
    values = [var.ami_arch]
  }
  filter {
    name   = "boot-mode"
    values = ["uefi"]
  }
}

locals {
  azs             = slice(data.aws_availability_zones.available.names, 0, 2)
  resolved_ami_id = var.velox_ami_id != "" ? var.velox_ami_id : data.aws_ami.velox[0].id
}

# --- Demo / Production 2-AZ VPC ---
resource "aws_vpc" "this" {
  cidr_block           = var.vpc_cidr
  enable_dns_hostnames = true
  enable_dns_support   = true
  tags                 = { Name = "velox-os-vpc" }
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = "velox-os-igw" }
}

resource "aws_subnet" "public" {
  count                   = 2
  vpc_id                  = aws_vpc.this.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, count.index)
  availability_zone       = local.azs[count.index]
  map_public_ip_on_launch = true
  tags                    = { Name = "velox-public-${local.azs[count.index]}" }
}

resource "aws_subnet" "private" {
  count             = 2
  vpc_id            = aws_vpc.this.id
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, count.index + 10)
  availability_zone = local.azs[count.index]
  tags              = { Name = "velox-private-${local.azs[count.index]}" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }
  tags = { Name = "velox-public-rt" }
}

resource "aws_route_table_association" "public" {
  count          = 2
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

# --- Velox OS Security Group ---
resource "aws_security_group" "velox" {
  name        = "velox-os-gateway-sg"
  description = "Velox OS NAT + Egress Firewall + WireGuard + HA Heartbeat"
  vpc_id      = aws_vpc.this.id

  ingress {
    description = "Private VPC egress traffic"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = [var.vpc_cidr]
  }

  ingress {
    description = "Velox OS API, Prometheus metrics, and Multi-AZ peer /healthz heartbeat"
    from_port   = 9090
    to_port     = 9090
    protocol    = "tcp"
    cidr_blocks = distinct([var.admin_cidr, var.vpc_cidr])
  }

  ingress {
    description = "WireGuard VPN"
    from_port   = 51820
    to_port     = 51820
    protocol    = "udp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "velox-os-sg" }
}

# --- 2-AZ High-Availability ENIs (source_dest_check = false is mandatory for NAT!) ---
resource "aws_network_interface" "velox" {
  count             = 2
  subnet_id         = aws_subnet.public[count.index].id
  security_groups   = [aws_security_group.velox.id]
  source_dest_check = false
  tags              = { Name = "velox-eni-${local.azs[count.index]}" }
}

resource "aws_eip" "velox" {
  count             = 2
  domain            = "vpc"
  network_interface = aws_network_interface.velox[count.index].id
  depends_on        = [aws_internet_gateway.this]
  tags              = { Name = "velox-eip-${local.azs[count.index]}" }
}

# --- Route each Private AZ Subnet's 0.0.0.0/0 through its local AZ Velox OS ENI ---
resource "aws_route_table" "private" {
  count  = 2
  vpc_id = aws_vpc.this.id
  route {
    cidr_block           = "0.0.0.0/0"
    network_interface_id = aws_network_interface.velox[count.index].id
  }
  tags = { Name = "velox-private-rt-${local.azs[count.index]}" }
}

resource "aws_route_table_association" "private" {
  count          = 2
  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private[count.index].id
}

# --- Least-Privilege IAM Role for Automatic Multi-AZ Route-Table Failover ---
resource "aws_iam_role" "velox_ha" {
  count = var.enable_ha_failover ? 1 : 0
  name  = "velox-os-ha-failover-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "velox_ha_replace_route" {
  count = var.enable_ha_failover ? 1 : 0
  name  = "velox-os-replace-route-only"
  role  = aws_iam_role.velox_ha[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["ec2:ReplaceRoute"]
      Resource = [for rt in aws_route_table.private : rt.arn]
    }]
  })
}

resource "aws_iam_instance_profile" "velox_ha" {
  count = var.enable_ha_failover ? 1 : 0
  name  = "velox-os-ha-profile"
  role  = aws_iam_role.velox_ha[0].name
}

# --- 2-AZ Velox OS Instances (Graviton ARM64 or x86_64, IMDSv2 Enforced, Built-In HA Failover) ---
resource "aws_instance" "velox" {
  count                = 2
  ami                  = local.resolved_ami_id
  instance_type        = var.instance_type
  iam_instance_profile = var.enable_ha_failover ? aws_iam_instance_profile.velox_ha[0].name : null

  user_data = join("\n", compact([
    "nat_mode: hairpin",
    "default_deny_domains: ${var.default_deny_domains ? "1" : "0"}",
    length(var.allow_domains) > 0 ? "allow_domains: ${join(",", var.allow_domains)}" : "",
    length(var.deny_domains) > 0 ? "deny_domains: ${join(",", var.deny_domains)}" : "",
    var.api_token != "" ? "api_token: ${var.api_token}" : "",
    var.enable_ha_failover ? "ha_peer: ${aws_network_interface.velox[1 - count.index].private_ip}:9090" : "",
    var.enable_ha_failover ? "ha_peer_rtb: ${aws_route_table.private[1 - count.index].id}" : "",
    var.enable_ha_failover ? "ha_my_rtb: ${aws_route_table.private[count.index].id}" : "",
    var.enable_ha_failover ? "ha_region: ${var.aws_region}" : "",
    var.enable_ha_failover ? "ha_interval_ms: 1000" : "",
    var.enable_ha_failover ? "ha_threshold: 3" : "",
  ]))

  network_interface {
    device_index         = 0
    network_interface_id = aws_network_interface.velox[count.index].id
  }

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required" # Enforce IMDSv2
    http_put_response_hop_limit = 1
  }

  tags = { Name = "velox-os-${local.azs[count.index]}" }
}
