output "velox_public_ips" {
  value       = [for e in aws_eip.velox : e.public_ip]
  description = "Static Elastic IPs of the 2-AZ Velox OS NAT + Egress Firewall gateways"
}

output "velox_private_ips" {
  value       = [for i in aws_instance.velox : i.private_ip]
  description = "Private VPC IPs of the Velox OS gateways (API & Prometheus on :9090)"
}

output "velox_instance_ids" {
  value       = [for i in aws_instance.velox : i.id]
  description = "EC2 instance IDs"
}

output "private_subnet_ids" {
  value       = [for s in aws_subnet.private : s.id]
  description = "Private subnets routed through Velox OS"
}
