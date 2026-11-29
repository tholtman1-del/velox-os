variable "aws_region" {
  type        = string
  default     = "us-east-1"
  description = "AWS region to deploy Velox OS"
}

variable "velox_ami_id" {
  type        = string
  default     = ""
  description = "Optional explicit Velox OS AMI ID (leave blank to auto-discover latest Community AMI for var.ami_arch)"
}

variable "ami_arch" {
  type        = string
  default     = "arm64"
  description = "Target architecture for automatic Community AMI discovery (arm64 for Graviton or x86_64 for Intel/AMD)"
}

variable "velox_ami_owner" {
  type        = string
  default     = "869390374211"
  description = "AWS Account ID owning the Velox OS Community AMIs (or 'self' for your own private build)"
}

variable "instance_type" {
  type        = string
  default     = "c7gn.large"
  description = "AWS ENA instance type matching your AMI arch (use 2+ vCPU like t4g.small / c7gn.large / c7gn.xlarge / c7i.large for native hardware DRV_MODE XDP)"
}

variable "vpc_cidr" {
  type        = string
  default     = "10.50.0.0/16"
  description = "VPC CIDR block"
}

variable "default_deny_domains" {
  type        = bool
  default     = true
  description = "Enable zero-trust default-deny TLS SNI & DNS egress filtering"
}

variable "allow_domains" {
  type        = list(string)
  default     = ["api.openai.com", "*.github.com", "*.amazonaws.com"]
  description = "Allowed outbound TLS SNI & DNS domains (supports exact and *.wildcard)"
}

variable "deny_domains" {
  type        = list(string)
  default     = []
  description = "Explicitly denied domains (overrides wildcard allow rules)"
}

variable "admin_cidr" {
  type        = string
  default     = "10.50.0.0/16"
  description = "CIDR permitted to query the Velox OS Prometheus /metrics & policy API (port 9090)"
}

variable "api_token" {
  type        = string
  default     = ""
  sensitive   = true
  description = "Optional Bearer token enabling authenticated live policy writes on :9090 (empty = read-only locked)"
}

variable "enable_ha_failover" {
  type        = bool
  default     = true
  description = "Enable built-in Multi-AZ peer heartbeat + AWS SigV4 ec2:ReplaceRoute automatic failover (<3s)"
}
