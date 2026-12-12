variable "region" {
  description = "OCI region of the VM."
  type        = string
  default     = "ap-hyderabad-1"
}

variable "tenancy_ocid" {
  description = "Tenancy OCID (Resource Manager fills this in)."
  type        = string
}

variable "compartment_ocid" {
  description = "Compartment of the VM; the tenancy OCID if you use the root compartment."
  type        = string
}

variable "dynamic_group" {
  description = "Dynamic group that matches the VM (already used for the Vault policy)."
  type        = string
  default     = "cra-a1-launcher"
}

variable "alert_email" {
  description = "Where alarms are sent. OCI emails a confirmation link first."
  type        = string
}

variable "instance_ocid" {
  description = "VM OCID for the memory alarm; leave empty to skip that alarm."
  type        = string
  default     = ""
}

variable "backup_bucket" {
  description = "Object Storage bucket for daily backups."
  type        = string
  default     = "cra-backups"
}

variable "backup_retention_days" {
  description = "Backups older than this are deleted by a lifecycle rule (keeps usage in the free tier)."
  type        = number
  default     = 14
}

variable "bastion_client_cidrs" {
  description = "Source ranges allowed to connect to the bastion."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "enable_lb" {
  description = "Create the Always Free load balancer (10 Mbps) and WAF in front of the VM."
  type        = bool
  default     = false
}

variable "tls_certificate_ocid" {
  description = "OCI Certificates certificate 'cra-tls' (created by cra-ops sync-cert); enables the HTTPS listener."
  type        = string
  default     = ""
}

variable "waf_rate_limit_per_minute" {
  description = "Requests per minute per client IP before the WAF answers 429."
  type        = number
  default     = 300
}

variable "waf_block_protections" {
  description = "Block (403) requests that match the Recommended protection rules in URL, query or headers."
  type        = bool
  default     = true
}

variable "waf_extra_sqli_keys" {
  description = "Extra WAF protection capability keys for SQL injection on URL/query/headers. Empty list turns them off."
  type        = list(string)
  default     = ["942100", "942190", "942260", "942270", "942360"]
}
