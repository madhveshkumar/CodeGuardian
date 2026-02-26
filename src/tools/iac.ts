import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import * as fs from "fs";
import * as path from "path";
import { runCommand } from "../utils/shell.js";

// Terraform security patterns with fix suggestions
const TERRAFORM_PATTERNS = [
  // ==================== AWS ====================
  // AWS S3
  {
    pattern: /acl\s*=\s*["']public-read["']/,
    severity: "high" as const,
    category: "AWS S3",
    message: "S3 bucket with public-read ACL",
    remediation: "Use private ACL and configure bucket policies for specific access",
    fix: {
      original: 'acl = "public-read"',
      replacement: 'acl = "private"',
      description: "Change ACL to private and use bucket policies for controlled access"
    }
  },
  {
    pattern: /acl\s*=\s*["']public-read-write["']/,
    severity: "critical" as const,
    category: "AWS S3",
    message: "S3 bucket with public-read-write ACL",
    remediation: "Never use public-read-write. Use private ACL with specific IAM policies",
    fix: {
      original: 'acl = "public-read-write"',
      replacement: 'acl = "private"',
      description: "Change ACL to private - public-read-write is extremely dangerous"
    }
  },
  {
    pattern: /server_side_encryption_configuration\s*\{[\s\S]*?\}/,
    severity: "info" as const,
    category: "AWS S3",
    message: "S3 encryption configured (good)",
    remediation: "",
    fix: null
  },
  {
    pattern: /aws_s3_bucket[^}]*(?!server_side_encryption)/,
    severity: "medium" as const,
    category: "AWS S3",
    message: "S3 bucket may not have encryption enabled",
    remediation: "Add server_side_encryption_configuration block with AES256 or aws:kms",
    fix: {
      original: "resource \"aws_s3_bucket\" \"example\" {\n  bucket = \"my-bucket\"\n}",
      replacement: `resource "aws_s3_bucket" "example" {
  bucket = "my-bucket"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "example" {
  bucket = aws_s3_bucket.example.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}`,
      description: "Add server-side encryption configuration resource"
    }
  },
  // AWS Security Groups
  {
    pattern: /cidr_blocks\s*=\s*\[\s*["']0\.0\.0\.0\/0["']\s*\]/,
    severity: "high" as const,
    category: "AWS Network",
    message: "Security group allows access from 0.0.0.0/0",
    remediation: "Restrict CIDR blocks to specific IP ranges or use VPC endpoints",
    fix: {
      original: 'cidr_blocks = ["0.0.0.0/0"]',
      replacement: 'cidr_blocks = ["10.0.0.0/8"]  # Restrict to internal network',
      description: "Replace 0.0.0.0/0 with specific CIDR ranges for your use case"
    }
  },
  {
    pattern: /from_port\s*=\s*0[\s\S]*?to_port\s*=\s*65535/,
    severity: "critical" as const,
    category: "AWS Network",
    message: "Security group allows all ports",
    remediation: "Specify only required ports instead of full range",
    fix: {
      original: "from_port = 0\n  to_port   = 65535",
      replacement: "from_port = 443\n  to_port   = 443  # Only HTTPS",
      description: "Specify only the ports your application needs"
    }
  },
  {
    pattern: /from_port\s*=\s*22[\s\S]*?cidr_blocks\s*=\s*\[\s*["']0\.0\.0\.0\/0["']/,
    severity: "critical" as const,
    category: "AWS Network",
    message: "SSH (port 22) open to the world",
    remediation: "Restrict SSH access to specific IPs or use bastion hosts/SSM",
    fix: {
      original: 'from_port   = 22\n  to_port     = 22\n  cidr_blocks = ["0.0.0.0/0"]',
      replacement: `from_port   = 22
  to_port     = 22
  cidr_blocks = ["10.0.0.0/8"]  # VPC internal only
  # Or better: Use AWS SSM Session Manager instead of SSH`,
      description: "Restrict SSH to VPC or specific IPs, or use SSM Session Manager"
    }
  },
  {
    pattern: /from_port\s*=\s*3389[\s\S]*?cidr_blocks\s*=\s*\[\s*["']0\.0\.0\.0\/0["']/,
    severity: "critical" as const,
    category: "AWS Network",
    message: "RDP (port 3389) open to the world",
    remediation: "Never expose RDP to internet. Use VPN or bastion hosts",
    fix: {
      original: 'from_port   = 3389\n  cidr_blocks = ["0.0.0.0/0"]',
      replacement: `from_port   = 3389
  to_port     = 3389
  cidr_blocks = []  # Remove public access
  # Use AWS Systems Manager Fleet Manager or VPN instead`,
      description: "Remove public RDP access; use VPN or AWS Systems Manager"
    }
  },
  // AWS IAM
  {
    pattern: /["']Action["']\s*:\s*\[\s*["']\*["']\s*\]/,
    severity: "high" as const,
    category: "AWS IAM",
    message: "IAM policy with Action: * (all actions)",
    remediation: "Follow least privilege principle. Specify only required actions",
    fix: {
      original: '"Action": ["*"]',
      replacement: `"Action": [
    "s3:GetObject",
    "s3:PutObject"
  ]  # Only specific actions needed`,
      description: "Replace wildcard with specific IAM actions your application needs"
    }
  },
  {
    pattern: /["']Resource["']\s*:\s*["']\*["']/,
    severity: "high" as const,
    category: "AWS IAM",
    message: "IAM policy with Resource: * (all resources)",
    remediation: "Specify exact resource ARNs instead of wildcards",
    fix: {
      original: '"Resource": "*"',
      replacement: '"Resource": "arn:aws:s3:::my-bucket/*"  # Specific resource ARN',
      description: "Replace wildcard with specific resource ARNs"
    }
  },
  // AWS RDS
  {
    pattern: /publicly_accessible\s*=\s*true/,
    severity: "high" as const,
    category: "AWS Database",
    message: "RDS instance is publicly accessible",
    remediation: "Set publicly_accessible = false and use VPC private subnets",
    fix: {
      original: "publicly_accessible = true",
      replacement: "publicly_accessible = false",
      description: "Disable public accessibility for RDS"
    }
  },
  {
    pattern: /storage_encrypted\s*=\s*false/,
    severity: "high" as const,
    category: "AWS Database",
    message: "RDS storage encryption disabled",
    remediation: "Set storage_encrypted = true and specify kms_key_id",
    fix: {
      original: "storage_encrypted = false",
      replacement: "storage_encrypted = true\n  kms_key_id        = aws_kms_key.rds.arn",
      description: "Enable storage encryption with KMS key"
    }
  },
  // AWS EC2
  {
    pattern: /associate_public_ip_address\s*=\s*true/,
    severity: "medium" as const,
    category: "AWS Compute",
    message: "EC2 instance with public IP",
    remediation: "Consider using NAT gateway or VPC endpoints instead of public IPs",
    fix: {
      original: "associate_public_ip_address = true",
      replacement: "associate_public_ip_address = false\n  # Use NAT Gateway for outbound internet access",
      description: "Disable public IP and use NAT Gateway for outbound access"
    }
  },
  // Hardcoded secrets (generic)
  {
    pattern: /(?:password|secret|key|token)\s*=\s*["'][^"'$]+["']/i,
    severity: "critical" as const,
    category: "Secrets",
    message: "Hardcoded secret in Terraform code",
    remediation: "Use variables, AWS Secrets Manager, or HashiCorp Vault",
    fix: {
      original: 'password = "hardcoded_password"',
      replacement: `password = var.db_password  # Define in variables.tf

# Or use AWS Secrets Manager
data "aws_secretsmanager_secret_version" "db" {
  secret_id = "my-db-password"
}
password = data.aws_secretsmanager_secret_version.db.secret_string`,
      description: "Use Terraform variables or AWS Secrets Manager"
    }
  },

  // ==================== GOOGLE CLOUD (GCP) ====================
  // GCP Storage
  {
    pattern: /google_storage_bucket[\s\S]*?uniform_bucket_level_access\s*=\s*false/,
    severity: "high" as const,
    category: "GCP Storage",
    message: "GCS bucket without uniform bucket-level access",
    remediation: "Enable uniform bucket-level access for consistent IAM permissions",
    fix: {
      original: "uniform_bucket_level_access = false",
      replacement: "uniform_bucket_level_access = true",
      description: "Enable uniform bucket-level access for consistent permissions"
    }
  },
  {
    pattern: /google_storage_bucket_iam_binding[\s\S]*?allUsers/,
    severity: "critical" as const,
    category: "GCP Storage",
    message: "GCS bucket publicly accessible to allUsers",
    remediation: "Remove allUsers and use specific service accounts or groups",
    fix: {
      original: 'members = ["allUsers"]',
      replacement: 'members = ["serviceAccount:my-sa@project.iam.gserviceaccount.com"]',
      description: "Replace allUsers with specific service accounts"
    }
  },
  {
    pattern: /google_storage_bucket_iam_binding[\s\S]*?allAuthenticatedUsers/,
    severity: "high" as const,
    category: "GCP Storage",
    message: "GCS bucket accessible to allAuthenticatedUsers",
    remediation: "Remove allAuthenticatedUsers - this includes ANY Google account",
    fix: {
      original: 'members = ["allAuthenticatedUsers"]',
      replacement: 'members = ["group:my-team@company.com"]',
      description: "Replace allAuthenticatedUsers with specific groups or users"
    }
  },
  // GCP Compute
  {
    pattern: /google_compute_instance[\s\S]*?enable_secure_boot\s*=\s*false/,
    severity: "medium" as const,
    category: "GCP Compute",
    message: "GCE instance without Secure Boot enabled",
    remediation: "Enable Secure Boot in shielded_instance_config",
    fix: {
      original: "enable_secure_boot = false",
      replacement: `shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }`,
      description: "Enable all shielded VM options for enhanced security"
    }
  },
  {
    pattern: /google_compute_firewall[\s\S]*?source_ranges\s*=\s*\[\s*["']0\.0\.0\.0\/0["']/,
    severity: "high" as const,
    category: "GCP Network",
    message: "GCP firewall rule allows traffic from 0.0.0.0/0",
    remediation: "Restrict source_ranges to specific CIDR blocks",
    fix: {
      original: 'source_ranges = ["0.0.0.0/0"]',
      replacement: 'source_ranges = ["10.0.0.0/8"]  # Internal network only',
      description: "Restrict firewall to internal networks or specific IPs"
    }
  },
  {
    pattern: /google_compute_firewall[\s\S]*?allow\s*\{[\s\S]*?ports\s*=\s*\[\s*["']0-65535["']/,
    severity: "critical" as const,
    category: "GCP Network",
    message: "GCP firewall allows all ports",
    remediation: "Specify only required ports",
    fix: {
      original: 'ports = ["0-65535"]',
      replacement: 'ports = ["443", "80"]  # Only required ports',
      description: "Restrict to specific ports your application needs"
    }
  },
  {
    pattern: /google_compute_firewall[\s\S]*?allow\s*\{[\s\S]*?protocol\s*=\s*["']all["']/,
    severity: "critical" as const,
    category: "GCP Network",
    message: "GCP firewall allows all protocols",
    remediation: "Specify only required protocols (tcp, udp)",
    fix: {
      original: 'protocol = "all"',
      replacement: 'protocol = "tcp"',
      description: "Restrict to specific protocol (tcp/udp)"
    }
  },
  // GCP SQL
  {
    pattern: /google_sql_database_instance[\s\S]*?require_ssl\s*=\s*false/,
    severity: "high" as const,
    category: "GCP Database",
    message: "Cloud SQL instance does not require SSL",
    remediation: "Set require_ssl = true in ip_configuration",
    fix: {
      original: "require_ssl = false",
      replacement: "require_ssl = true",
      description: "Require SSL for all database connections"
    }
  },
  {
    pattern: /google_sql_database_instance[\s\S]*?ipv4_enabled\s*=\s*true/,
    severity: "medium" as const,
    category: "GCP Database",
    message: "Cloud SQL has public IP enabled",
    remediation: "Use private IP with VPC peering instead",
    fix: {
      original: "ipv4_enabled = true",
      replacement: `ipv4_enabled    = false
    private_network = google_compute_network.private.id`,
      description: "Disable public IP and use private networking"
    }
  },
  {
    pattern: /google_sql_database_instance[\s\S]*?authorized_networks[\s\S]*?value\s*=\s*["']0\.0\.0\.0\/0["']/,
    severity: "critical" as const,
    category: "GCP Database",
    message: "Cloud SQL allows connections from any IP (0.0.0.0/0)",
    remediation: "Restrict authorized_networks to specific IPs or use private IP",
    fix: {
      original: 'value = "0.0.0.0/0"',
      replacement: 'value = "10.0.0.0/8"  # Or remove and use private IP only',
      description: "Restrict to specific IP ranges or use private networking"
    }
  },
  // GCP IAM
  {
    pattern: /google_project_iam_binding[\s\S]*?roles\/owner/,
    severity: "high" as const,
    category: "GCP IAM",
    message: "Project-level Owner role assigned",
    remediation: "Use more specific roles following least privilege principle",
    fix: {
      original: 'role = "roles/owner"',
      replacement: 'role = "roles/editor"  # Or better: use specific roles like roles/compute.admin',
      description: "Replace Owner with specific roles needed for the use case"
    }
  },
  {
    pattern: /google_project_iam_binding[\s\S]*?allUsers/,
    severity: "critical" as const,
    category: "GCP IAM",
    message: "Project IAM binding includes allUsers",
    remediation: "Never grant project-level access to allUsers",
    fix: {
      original: 'members = ["allUsers"]',
      replacement: 'members = ["serviceAccount:specific-sa@project.iam.gserviceaccount.com"]',
      description: "Replace allUsers with specific service accounts or groups"
    }
  },
  // GCP GKE
  {
    pattern: /google_container_cluster[\s\S]*?enable_legacy_abac\s*=\s*true/,
    severity: "high" as const,
    category: "GCP GKE",
    message: "GKE cluster with legacy ABAC enabled",
    remediation: "Disable legacy ABAC and use RBAC",
    fix: {
      original: "enable_legacy_abac = true",
      replacement: "enable_legacy_abac = false",
      description: "Disable legacy ABAC and use Kubernetes RBAC"
    }
  },
  {
    pattern: /google_container_cluster[\s\S]*?master_authorized_networks_config\s*\{[\s\S]*?cidr_block\s*=\s*["']0\.0\.0\.0\/0["']/,
    severity: "high" as const,
    category: "GCP GKE",
    message: "GKE master accessible from any IP",
    remediation: "Restrict master_authorized_networks to specific CIDRs",
    fix: {
      original: 'cidr_block = "0.0.0.0/0"',
      replacement: 'cidr_block = "10.0.0.0/8"  # Corporate network only',
      description: "Restrict GKE master access to known networks"
    }
  },
  {
    pattern: /google_container_cluster[\s\S]*?private_cluster_config[\s\S]*?enable_private_nodes\s*=\s*false/,
    severity: "medium" as const,
    category: "GCP GKE",
    message: "GKE nodes have public IPs",
    remediation: "Enable private nodes for better security",
    fix: {
      original: "enable_private_nodes = false",
      replacement: `private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = false  # Or true for fully private
    master_ipv4_cidr_block  = "172.16.0.0/28"
  }`,
      description: "Enable private nodes to remove public IPs from worker nodes"
    }
  },

  // ==================== AZURE ====================
  // Azure Storage
  {
    pattern: /azurerm_storage_account[\s\S]*?allow_blob_public_access\s*=\s*true/,
    severity: "high" as const,
    category: "Azure Storage",
    message: "Azure Storage allows public blob access",
    remediation: "Set allow_blob_public_access = false",
    fix: {
      original: "allow_blob_public_access = true",
      replacement: "allow_blob_public_access = false",
      description: "Disable public blob access"
    }
  },
  {
    pattern: /azurerm_storage_account[\s\S]*?enable_https_traffic_only\s*=\s*false/,
    severity: "high" as const,
    category: "Azure Storage",
    message: "Azure Storage allows non-HTTPS traffic",
    remediation: "Set enable_https_traffic_only = true",
    fix: {
      original: "enable_https_traffic_only = false",
      replacement: "enable_https_traffic_only = true",
      description: "Enforce HTTPS-only traffic"
    }
  },
  {
    pattern: /azurerm_storage_account[\s\S]*?min_tls_version\s*=\s*["']TLS1_0["']/,
    severity: "high" as const,
    category: "Azure Storage",
    message: "Azure Storage using TLS 1.0",
    remediation: "Use TLS 1.2 minimum",
    fix: {
      original: 'min_tls_version = "TLS1_0"',
      replacement: 'min_tls_version = "TLS1_2"',
      description: "Enforce TLS 1.2 minimum for secure connections"
    }
  },
  {
    pattern: /azurerm_storage_account[\s\S]*?min_tls_version\s*=\s*["']TLS1_1["']/,
    severity: "medium" as const,
    category: "Azure Storage",
    message: "Azure Storage using TLS 1.1",
    remediation: "Use TLS 1.2 minimum",
    fix: {
      original: 'min_tls_version = "TLS1_1"',
      replacement: 'min_tls_version = "TLS1_2"',
      description: "Enforce TLS 1.2 minimum for secure connections"
    }
  },
  // Azure Network Security Group
  {
    pattern: /azurerm_network_security_rule[\s\S]*?source_address_prefix\s*=\s*["']\*["']/,
    severity: "high" as const,
    category: "Azure Network",
    message: "Azure NSG rule allows traffic from any source (*)",
    remediation: "Restrict source_address_prefix to specific CIDR",
    fix: {
      original: 'source_address_prefix = "*"',
      replacement: 'source_address_prefix = "10.0.0.0/8"',
      description: "Restrict to specific source addresses"
    }
  },
  {
    pattern: /azurerm_network_security_rule[\s\S]*?destination_port_range\s*=\s*["']\*["']/,
    severity: "critical" as const,
    category: "Azure Network",
    message: "Azure NSG rule allows all destination ports",
    remediation: "Specify only required ports",
    fix: {
      original: 'destination_port_range = "*"',
      replacement: 'destination_port_range = "443"',
      description: "Restrict to specific ports needed"
    }
  },
  {
    pattern: /azurerm_network_security_rule[\s\S]*?destination_port_range\s*=\s*["']22["'][\s\S]*?source_address_prefix\s*=\s*["']\*["']/,
    severity: "critical" as const,
    category: "Azure Network",
    message: "Azure NSG allows SSH from any source",
    remediation: "Restrict SSH to specific IPs or use Azure Bastion",
    fix: {
      original: 'destination_port_range = "22"\n  source_address_prefix  = "*"',
      replacement: `destination_port_range = "22"
  source_address_prefix  = "10.0.0.0/8"  # Or use Azure Bastion`,
      description: "Restrict SSH access or use Azure Bastion"
    }
  },
  {
    pattern: /azurerm_network_security_rule[\s\S]*?destination_port_range\s*=\s*["']3389["'][\s\S]*?source_address_prefix\s*=\s*["']\*["']/,
    severity: "critical" as const,
    category: "Azure Network",
    message: "Azure NSG allows RDP from any source",
    remediation: "Never expose RDP publicly. Use Azure Bastion or VPN",
    fix: {
      original: 'destination_port_range = "3389"\n  source_address_prefix  = "*"',
      replacement: `destination_port_range = "3389"
  source_address_prefix  = "VirtualNetwork"  # Or use Azure Bastion`,
      description: "Restrict RDP to VNet or use Azure Bastion"
    }
  },
  // Azure SQL
  {
    pattern: /azurerm_mssql_server[\s\S]*?public_network_access_enabled\s*=\s*true/,
    severity: "high" as const,
    category: "Azure Database",
    message: "Azure SQL Server has public network access enabled",
    remediation: "Disable public access and use Private Endpoints",
    fix: {
      original: "public_network_access_enabled = true",
      replacement: "public_network_access_enabled = false",
      description: "Disable public access and configure Private Endpoint"
    }
  },
  {
    pattern: /azurerm_mssql_server[\s\S]*?minimum_tls_version\s*=\s*["']1\.[01]["']/,
    severity: "high" as const,
    category: "Azure Database",
    message: "Azure SQL using outdated TLS version",
    remediation: "Set minimum_tls_version to 1.2",
    fix: {
      original: 'minimum_tls_version = "1.0"',
      replacement: 'minimum_tls_version = "1.2"',
      description: "Enforce TLS 1.2 minimum"
    }
  },
  {
    pattern: /azurerm_sql_firewall_rule[\s\S]*?start_ip_address\s*=\s*["']0\.0\.0\.0["'][\s\S]*?end_ip_address\s*=\s*["']255\.255\.255\.255["']/,
    severity: "critical" as const,
    category: "Azure Database",
    message: "Azure SQL firewall allows all IP addresses",
    remediation: "Restrict to specific IP ranges or use Private Endpoints",
    fix: {
      original: 'start_ip_address = "0.0.0.0"\n  end_ip_address   = "255.255.255.255"',
      replacement: `start_ip_address = "10.0.0.1"
  end_ip_address   = "10.0.0.255"  # Specific range only`,
      description: "Restrict firewall to specific IP ranges"
    }
  },
  // Azure Key Vault
  {
    pattern: /azurerm_key_vault[\s\S]*?purge_protection_enabled\s*=\s*false/,
    severity: "medium" as const,
    category: "Azure Security",
    message: "Azure Key Vault without purge protection",
    remediation: "Enable purge_protection_enabled to prevent permanent deletion",
    fix: {
      original: "purge_protection_enabled = false",
      replacement: "purge_protection_enabled = true",
      description: "Enable purge protection to prevent accidental permanent deletion"
    }
  },
  {
    pattern: /azurerm_key_vault[\s\S]*?soft_delete_retention_days\s*=\s*[0-6]\b/,
    severity: "low" as const,
    category: "Azure Security",
    message: "Azure Key Vault with short soft delete retention",
    remediation: "Set soft_delete_retention_days to at least 7 (recommended: 90)",
    fix: {
      original: "soft_delete_retention_days = 7",
      replacement: "soft_delete_retention_days = 90",
      description: "Increase retention period for better recovery options"
    }
  },
  // Azure AKS
  {
    pattern: /azurerm_kubernetes_cluster[\s\S]*?enable_rbac\s*=\s*false/,
    severity: "high" as const,
    category: "Azure AKS",
    message: "Azure AKS cluster without RBAC",
    remediation: "Enable RBAC for AKS cluster",
    fix: {
      original: "enable_rbac = false",
      replacement: "enable_rbac = true",
      description: "Enable RBAC for proper access control"
    }
  },
  {
    pattern: /azurerm_kubernetes_cluster[\s\S]*?private_cluster_enabled\s*=\s*false/,
    severity: "medium" as const,
    category: "Azure AKS",
    message: "Azure AKS API server is publicly accessible",
    remediation: "Enable private cluster for production workloads",
    fix: {
      original: "private_cluster_enabled = false",
      replacement: "private_cluster_enabled = true",
      description: "Enable private cluster to hide API server from public internet"
    }
  },
  {
    pattern: /azurerm_kubernetes_cluster[\s\S]*?api_server_authorized_ip_ranges\s*=\s*\[\s*["']0\.0\.0\.0\/0["']/,
    severity: "high" as const,
    category: "Azure AKS",
    message: "Azure AKS API server accessible from any IP",
    remediation: "Restrict api_server_authorized_ip_ranges to specific CIDRs",
    fix: {
      original: 'api_server_authorized_ip_ranges = ["0.0.0.0/0"]',
      replacement: 'api_server_authorized_ip_ranges = ["10.0.0.0/8"]  # Corporate network',
      description: "Restrict API server access to known networks"
    }
  },
  // Azure App Service
  {
    pattern: /azurerm_app_service[\s\S]*?https_only\s*=\s*false/,
    severity: "high" as const,
    category: "Azure App Service",
    message: "Azure App Service allows HTTP traffic",
    remediation: "Set https_only = true",
    fix: {
      original: "https_only = false",
      replacement: "https_only = true",
      description: "Enforce HTTPS-only traffic"
    }
  },
  {
    pattern: /azurerm_app_service[\s\S]*?min_tls_version\s*=\s*["']1\.[01]["']/,
    severity: "high" as const,
    category: "Azure App Service",
    message: "Azure App Service using outdated TLS",
    remediation: "Set min_tls_version to 1.2",
    fix: {
      original: 'min_tls_version = "1.0"',
      replacement: 'min_tls_version = "1.2"',
      description: "Enforce TLS 1.2 minimum"
    }
  },
  {
    pattern: /azurerm_function_app[\s\S]*?https_only\s*=\s*false/,
    severity: "high" as const,
    category: "Azure Functions",
    message: "Azure Function App allows HTTP traffic",
    remediation: "Set https_only = true",
    fix: {
      original: "https_only = false",
      replacement: "https_only = true",
      description: "Enforce HTTPS-only traffic"
    }
  }
];

// CloudFormation patterns with fix suggestions
const CLOUDFORMATION_PATTERNS = [
  {
    pattern: /"PublicAccessBlockConfiguration"[\s\S]*?"BlockPublicAcls"\s*:\s*false/,
    severity: "high" as const,
    category: "S3",
    message: "S3 public access block disabled",
    remediation: "Enable all public access block settings",
    fix: {
      original: '"BlockPublicAcls": false',
      replacement: `"PublicAccessBlockConfiguration": {
  "BlockPublicAcls": true,
  "BlockPublicPolicy": true,
  "IgnorePublicAcls": true,
  "RestrictPublicBuckets": true
}`,
      description: "Enable all four public access block settings"
    }
  },
  {
    pattern: /CidrIp['"]\s*:\s*['"]0\.0\.0\.0\/0/,
    severity: "high" as const,
    category: "Network",
    message: "Security group ingress from 0.0.0.0/0",
    remediation: "Restrict to specific CIDR ranges",
    fix: {
      original: '"CidrIp": "0.0.0.0/0"',
      replacement: '"CidrIp": "10.0.0.0/8"',
      description: "Replace with specific CIDR range for your network"
    }
  },
  {
    pattern: /FromPort['"]\s*:\s*0[\s\S]*?ToPort['"]\s*:\s*65535/,
    severity: "critical" as const,
    category: "Network",
    message: "Security group allows all ports",
    remediation: "Specify only required port ranges",
    fix: {
      original: '"FromPort": 0,\n"ToPort": 65535',
      replacement: '"FromPort": 443,\n"ToPort": 443',
      description: "Specify only required ports (e.g., 443 for HTTPS)"
    }
  },
  {
    pattern: /PubliclyAccessible['"]\s*:\s*true/i,
    severity: "high" as const,
    category: "Database",
    message: "Database publicly accessible",
    remediation: "Set PubliclyAccessible to false",
    fix: {
      original: '"PubliclyAccessible": true',
      replacement: '"PubliclyAccessible": false',
      description: "Disable public accessibility for database"
    }
  }
];

export function registerIaCTools(server: McpServer) {
  // Scan Terraform files
  server.tool(
    "scan_terraform",
    {
      path: z.string().describe("Path to Terraform file or directory"),
      useExternal: z.boolean().optional().describe("Try to use tfsec/checkov if available (default: true)")
    },
    async ({ path: targetPath, useExternal = true }) => {
      if (!fs.existsSync(targetPath)) {
        return {
          content: [{
            type: "text" as const,
            text: JSON.stringify({ error: `Path not found: ${targetPath}` }, null, 2)
          }]
        };
      }

      // Try external tools first if requested
      if (useExternal) {
        // Try tfsec
        let result = await runCommand(`tfsec ${targetPath} --format json`);
        if (result.exitCode === 0) {
          try {
            const output = JSON.parse(result.stdout);
            return {
              content: [{
                type: "text" as const,
                text: JSON.stringify({
                  tool: "tfsec",
                  path: targetPath,
                  results: output
                }, null, 2)
              }]
            };
          } catch {
            // Continue to built-in scanning
          }
        }

        // Try checkov
        result = await runCommand(`checkov -d ${targetPath} -o json`);
        if (result.exitCode === 0) {
          try {
            const output = JSON.parse(result.stdout);
            return {
              content: [{
                type: "text" as const,
                text: JSON.stringify({
                  tool: "checkov",
                  path: targetPath,
                  results: output
                }, null, 2)
              }]
            };
          } catch {
            // Continue to built-in scanning
          }
        }
      }

      // Built-in scanning
      const findings: Array<{
        file: string;
        line: number;
        severity: string;
        category: string;
        message: string;
        remediation: string;
        code: string;
        fix?: {
          original: string;
          replacement: string;
          description: string;
        };
      }> = [];

      const files = getFilesToScan(targetPath, [".tf"]);

      for (const file of files) {
        const content = fs.readFileSync(file, "utf-8");
        const lines = content.split("\n");

        for (const pattern of TERRAFORM_PATTERNS) {
          if (pattern.severity === "info") continue; // Skip informational

          const matches = content.matchAll(new RegExp(pattern.pattern, "gi"));
          for (const match of matches) {
            // Find line number
            const beforeMatch = content.substring(0, match.index);
            const lineNum = beforeMatch.split("\n").length;

            findings.push({
              file: path.relative(targetPath, file),
              line: lineNum,
              severity: pattern.severity,
              category: pattern.category,
              message: pattern.message,
              remediation: pattern.remediation,
              code: lines[lineNum - 1]?.trim() || "",
              fix: pattern.fix || undefined
            });
          }
        }
      }

      // Group by severity
      const bySeverity = {
        critical: findings.filter(f => f.severity === "critical"),
        high: findings.filter(f => f.severity === "high"),
        medium: findings.filter(f => f.severity === "medium"),
        low: findings.filter(f => f.severity === "low")
      };

      return {
        content: [{
          type: "text" as const,
          text: JSON.stringify({
            tool: "built-in",
            path: targetPath,
            filesScanned: files.length,
            summary: {
              total: findings.length,
              critical: bySeverity.critical.length,
              high: bySeverity.high.length,
              medium: bySeverity.medium.length,
              low: bySeverity.low.length
            },
            findings,
            recommendation: "For more comprehensive scanning, install tfsec (brew install tfsec) or checkov (pip install checkov)"
          }, null, 2)
        }]
      };
    }
  );

  // Scan CloudFormation templates
  server.tool(
    "scan_cloudformation",
    {
      path: z.string().describe("Path to CloudFormation template or directory"),
      useExternal: z.boolean().optional().describe("Try to use cfn-lint/checkov if available")
    },
    async ({ path: targetPath, useExternal = true }) => {
      if (!fs.existsSync(targetPath)) {
        return {
          content: [{
            type: "text" as const,
            text: JSON.stringify({ error: `Path not found: ${targetPath}` }, null, 2)
          }]
        };
      }

      // Try external tools
      if (useExternal) {
        // Try cfn-lint
        let result = await runCommand(`cfn-lint ${targetPath} -f json`);
        if (result.exitCode === 0 || result.stdout.includes("[")) {
          try {
            const output = JSON.parse(result.stdout);
            return {
              content: [{
                type: "text" as const,
                text: JSON.stringify({
                  tool: "cfn-lint",
                  path: targetPath,
                  results: output
                }, null, 2)
              }]
            };
          } catch {
            // Continue
          }
        }

        // Try checkov for CFN
        result = await runCommand(`checkov -f ${targetPath} --framework cloudformation -o json`);
        if (result.exitCode === 0) {
          try {
            const output = JSON.parse(result.stdout);
            return {
              content: [{
                type: "text" as const,
                text: JSON.stringify({
                  tool: "checkov",
                  path: targetPath,
                  results: output
                }, null, 2)
              }]
            };
          } catch {
            // Continue
          }
        }
      }

      // Built-in scanning
      const findings: Array<{
        file: string;
        severity: string;
        category: string;
        message: string;
        remediation: string;
        fix?: {
          original: string;
          replacement: string;
          description: string;
        };
      }> = [];

      const files = getFilesToScan(targetPath, [".json", ".yaml", ".yml", ".template"]);

      for (const file of files) {
        const content = fs.readFileSync(file, "utf-8");

        // Quick check if it's a CloudFormation template
        if (!content.includes("AWSTemplateFormatVersion") && !content.includes("Resources")) {
          continue;
        }

        for (const pattern of CLOUDFORMATION_PATTERNS) {
          if (pattern.pattern.test(content)) {
            findings.push({
              file: path.relative(targetPath, file),
              severity: pattern.severity,
              category: pattern.category,
              message: pattern.message,
              remediation: pattern.remediation,
              fix: pattern.fix || undefined
            });
          }
        }
      }

      return {
        content: [{
          type: "text" as const,
          text: JSON.stringify({
            tool: "built-in",
            path: targetPath,
            filesScanned: files.length,
            summary: {
              total: findings.length,
              critical: findings.filter(f => f.severity === "critical").length,
              high: findings.filter(f => f.severity === "high").length,
              medium: findings.filter(f => f.severity === "medium").length
            },
            findings,
            recommendation: "For comprehensive scanning, install cfn-lint (pip install cfn-lint) or checkov"
          }, null, 2)
        }]
      };
    }
  );

  // Scan Kubernetes manifests
  server.tool(
    "scan_kubernetes",
    {
      path: z.string().describe("Path to Kubernetes manifest or directory")
    },
    async ({ path: targetPath }) => {
      if (!fs.existsSync(targetPath)) {
        return {
          content: [{
            type: "text" as const,
            text: JSON.stringify({ error: `Path not found: ${targetPath}` }, null, 2)
          }]
        };
      }

      // Try kubesec
      let result = await runCommand(`kubesec scan ${targetPath}`);
      if (result.exitCode === 0) {
        try {
          const output = JSON.parse(result.stdout);
          return {
            content: [{
              type: "text" as const,
              text: JSON.stringify({
                tool: "kubesec",
                path: targetPath,
                results: output
              }, null, 2)
            }]
          };
        } catch {
          // Continue
        }
      }

      // Try trivy for K8s
      result = await runCommand(`trivy config ${targetPath} --format json`);
      if (result.exitCode === 0) {
        try {
          const output = JSON.parse(result.stdout);
          return {
            content: [{
              type: "text" as const,
              text: JSON.stringify({
                tool: "trivy",
                path: targetPath,
                results: output
              }, null, 2)
            }]
          };
        } catch {
          // Continue
        }
      }

      // Built-in basic scanning
      const files = getFilesToScan(targetPath, [".yaml", ".yml"]);
      const findings: Array<{
        file: string;
        severity: string;
        message: string;
        remediation: string;
        fix?: {
          original: string;
          replacement: string;
          description: string;
        };
      }> = [];

      const k8sPatterns = [
        { 
          pattern: /privileged:\s*true/, 
          severity: "critical", 
          message: "Privileged container", 
          remediation: "Set privileged: false",
          fix: {
            original: "privileged: true",
            replacement: "privileged: false",
            description: "Disable privileged mode"
          }
        },
        { 
          pattern: /runAsUser:\s*0/, 
          severity: "high", 
          message: "Container running as root", 
          remediation: "Use non-root user (runAsUser: 1000+)",
          fix: {
            original: "runAsUser: 0",
            replacement: `runAsUser: 1000
runAsNonRoot: true`,
            description: "Run as non-root user"
          }
        },
        { 
          pattern: /allowPrivilegeEscalation:\s*true/, 
          severity: "high", 
          message: "Privilege escalation allowed", 
          remediation: "Set allowPrivilegeEscalation: false",
          fix: {
            original: "allowPrivilegeEscalation: true",
            replacement: "allowPrivilegeEscalation: false",
            description: "Disable privilege escalation"
          }
        },
        { 
          pattern: /hostNetwork:\s*true/, 
          severity: "medium", 
          message: "Using host network", 
          remediation: "Avoid hostNetwork unless required",
          fix: {
            original: "hostNetwork: true",
            replacement: "hostNetwork: false",
            description: "Disable host network unless required"
          }
        },
        { 
          pattern: /hostPID:\s*true/, 
          severity: "medium", 
          message: "Using host PID namespace", 
          remediation: "Avoid hostPID unless required",
          fix: {
            original: "hostPID: true",
            replacement: "hostPID: false",
            description: "Disable host PID namespace"
          }
        },
        { 
          pattern: /readOnlyRootFilesystem:\s*false/, 
          severity: "low", 
          message: "Writable root filesystem", 
          remediation: "Set readOnlyRootFilesystem: true",
          fix: {
            original: "readOnlyRootFilesystem: false",
            replacement: "readOnlyRootFilesystem: true",
            description: "Make root filesystem read-only"
          }
        }
      ];

      for (const file of files) {
        const content = fs.readFileSync(file, "utf-8");
        if (!content.includes("apiVersion") || !content.includes("kind")) continue;

        for (const pattern of k8sPatterns) {
          if (pattern.pattern.test(content)) {
            findings.push({
              file: path.relative(targetPath, file),
              severity: pattern.severity,
              message: pattern.message,
              remediation: pattern.remediation,
              fix: pattern.fix
            });
          }
        }
      }

      return {
        content: [{
          type: "text" as const,
          text: JSON.stringify({
            tool: "built-in",
            path: targetPath,
            filesScanned: files.length,
            findings,
            recommendation: "For comprehensive K8s scanning, install kubesec or trivy"
          }, null, 2)
        }]
      };
    }
  );

  // Combined IaC scan
  server.tool(
    "scan_iac",
    {
      projectPath: z.string().describe("Path to project root with IaC files")
    },
    async ({ projectPath }) => {
      if (!fs.existsSync(projectPath)) {
        return {
          content: [{
            type: "text" as const,
            text: JSON.stringify({ error: `Path not found: ${projectPath}` }, null, 2)
          }]
        };
      }

      const results: Record<string, unknown> = {
        projectPath,
        scannedAt: new Date().toISOString(),
        findings: {
          terraform: [],
          cloudformation: [],
          kubernetes: [],
          docker: []
        }
      };

      // Detect and scan Terraform
      const tfFiles = getFilesToScan(projectPath, [".tf"]);
      if (tfFiles.length > 0) {
        results.findings = {
          ...(results.findings as Record<string, unknown[]>),
          terraform: [`Found ${tfFiles.length} Terraform files. Use scan_terraform for detailed analysis.`]
        };
      }

      // Detect and scan CloudFormation
      const cfnFiles = getFilesToScan(projectPath, [".template", ".yaml", ".yml", ".json"]).filter(f => {
        try {
          const content = fs.readFileSync(f, "utf-8");
          return content.includes("AWSTemplateFormatVersion") || content.includes("Resources");
        } catch {
          return false;
        }
      });
      if (cfnFiles.length > 0) {
        (results.findings as Record<string, unknown[]>).cloudformation = [`Found ${cfnFiles.length} CloudFormation templates. Use scan_cloudformation for detailed analysis.`];
      }

      // Detect Kubernetes
      const k8sFiles = getFilesToScan(projectPath, [".yaml", ".yml"]).filter(f => {
        try {
          const content = fs.readFileSync(f, "utf-8");
          return content.includes("apiVersion") && content.includes("kind");
        } catch {
          return false;
        }
      });
      if (k8sFiles.length > 0) {
        (results.findings as Record<string, unknown[]>).kubernetes = [`Found ${k8sFiles.length} Kubernetes manifests. Use scan_kubernetes for detailed analysis.`];
      }

      // Detect Dockerfiles
      const dockerfiles = getFilesToScan(projectPath, [""]).filter(f => 
        path.basename(f).toLowerCase().includes("dockerfile")
      );
      if (dockerfiles.length > 0) {
        (results.findings as Record<string, unknown[]>).docker = [`Found ${dockerfiles.length} Dockerfiles. Use analyze_dockerfile for detailed analysis.`];
      }

      results.summary = {
        terraformFiles: tfFiles.length,
        cloudformationTemplates: cfnFiles.length,
        kubernetesManifests: k8sFiles.length,
        dockerfiles: dockerfiles.length
      };

      return {
        content: [{
          type: "text" as const,
          text: JSON.stringify(results, null, 2)
        }]
      };
    }
  );
}

function getFilesToScan(targetPath: string, extensions: string[]): string[] {
  const files: string[] = [];
  const stats = fs.statSync(targetPath);

  if (stats.isFile()) {
    return [targetPath];
  }

  const scanDir = (dir: string) => {
    try {
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      
      for (const entry of entries) {
        const fullPath = path.join(dir, entry.name);
        
        if (entry.isDirectory()) {
          if (![".git", "node_modules", ".terraform", "vendor"].includes(entry.name)) {
            scanDir(fullPath);
          }
        } else if (entry.isFile()) {
          const ext = path.extname(entry.name).toLowerCase();
          if (extensions.length === 0 || extensions.includes(ext)) {
            files.push(fullPath);
          }
        }
      }
    } catch {
      // Skip directories we can't read
    }
  };

  scanDir(targetPath);
  return files;
}
