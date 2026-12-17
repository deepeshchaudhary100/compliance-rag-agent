variable "project" {
  type    = string
  default = "demo-guardrail"
}

variable "region" {
  type    = string
  default = "asia-south1"
}

variable "access_token" {
  type        = string
  default     = "offline-plan-no-credentials"
  sensitive   = true
  description = "Placeholder so the demo plans without Google credentials; never a real token."
}
