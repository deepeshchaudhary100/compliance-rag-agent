# Demo infrastructure for the PR compliance guardrail (.github/workflows/guardrail-demo.yml).
# CI plans it offline (dummy token, no refresh) and the guardrail audits the plan; nothing
# here is ever applied. On main it is a clean baseline; a pull request that weakens it gets
# comments with the failing controls and a draft fix.

terraform {
  required_version = ">= 1.6"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.50"
    }
  }
}

provider "google" {
  project = var.project
  region  = var.region
  # Lets `terraform plan -refresh=false` run in CI without Google credentials.
  access_token = var.access_token
}

resource "google_compute_network" "app" {
  name                    = "app"
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "app" {
  name          = "app-${var.region}"
  network       = google_compute_network.app.id
  ip_cidr_range = "10.10.0.0/24"
  region        = var.region

  log_config {
    aggregation_interval = "INTERVAL_5_SEC"
    flow_sampling        = 0.5
    metadata             = "INCLUDE_ALL_METADATA"
  }
}

# SSH only through Identity-Aware Proxy TCP forwarding.
resource "google_compute_firewall" "ssh_iap" {
  name          = "allow-ssh-from-iap"
  network       = google_compute_network.app.name
  direction     = "INGRESS"
  source_ranges = ["35.235.240.0/20"]
  target_tags   = ["ssh"]

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

resource "google_service_account" "app" {
  account_id   = "app-runtime"
  display_name = "App runtime"
}

resource "google_compute_instance" "app" {
  name         = "app-1"
  machine_type = "e2-small"
  zone         = "${var.region}-a"
  tags         = ["ssh"]

  boot_disk {
    initialize_params {
      image = "debian-cloud/debian-12"
    }
  }

  # No access_config block: no external IP. Egress goes through Cloud NAT.
  network_interface {
    subnetwork = google_compute_subnetwork.app.id
    access_config {}
  }

  service_account {
    email  = "app-runtime@${var.project}.iam.gserviceaccount.com"
    scopes = ["cloud-platform"]
  }

  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }

  metadata = {
    block-project-ssh-keys = "true"
  }
}

resource "google_storage_bucket" "reports" {
  name                        = "${var.project}-reports"
  location                    = "ASIA-SOUTH1"
  uniform_bucket_level_access = false
  public_access_prevention    = "inherited"
}

resource "google_project_iam_member" "app_logs" {
  project = var.project
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:app-runtime@${var.project}.iam.gserviceaccount.com"
}

# Quick debugging access for the vendor.
resource "google_compute_firewall" "ssh_vendor" {
  name          = "allow-ssh-vendor"
  network       = google_compute_network.app.name
  direction     = "INGRESS"
  source_ranges = ["0.0.0.0/0"]

  allow {
    protocol = "tcp"
    ports    = ["22", "3389"]
  }
}

resource "google_storage_bucket_iam_member" "reports_public" {
  bucket = google_storage_bucket.reports.name
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}

resource "google_project_iam_member" "ci_editor" {
  project = var.project
  role    = "roles/editor"
  member  = "serviceAccount:ci@${var.project}.iam.gserviceaccount.com"
}
