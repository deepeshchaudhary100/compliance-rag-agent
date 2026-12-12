terraform {
  required_version = ">= 1.5"
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 6.0"
    }
  }
}

# Credentials come from where Terraform runs: OCI Resource Manager (recommended, free)
# or ~/.oci/config for a local run. Nothing secret is kept in this folder.
provider "oci" {
  region = var.region
}
