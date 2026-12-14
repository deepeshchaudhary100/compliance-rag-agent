# Monitoring, alerting and backups for the compliance-rag-agent VM. Everything here is in
# OCI's Always Free tier: Notifications (email), Monitoring alarms, Object Storage.
# The VM, its dynamic group, the Vault and the Vault read policy already exist and are
# not managed here (see README.md in this folder).

locals {
  c = var.compartment_ocid
}

data "oci_objectstorage_namespace" "ns" {
  compartment_id = var.tenancy_ocid
}

# --- alerts -------------------------------------------------------------------

resource "oci_ons_notification_topic" "alerts" {
  compartment_id = local.c
  name           = "cra-alerts"
  description    = "Alarms for rag.vexibit.com"
}

resource "oci_ons_subscription" "email" {
  compartment_id = local.c
  topic_id       = oci_ons_notification_topic.alerts.id
  protocol       = "EMAIL"
  endpoint       = var.alert_email
}

# cra-ops health posts health_up every 5 minutes (1 = /healthz answered "ok").
resource "oci_monitoring_alarm" "app_down" {
  compartment_id               = local.c
  metric_compartment_id        = local.c
  display_name                 = "cra-app-down"
  namespace                    = "cra_app"
  query                        = "health_up[5m].max() < 1"
  severity                     = "CRITICAL"
  pending_duration             = "PT10M"
  repeat_notification_duration = "PT4H"
  destinations                 = [oci_ons_notification_topic.alerts.id]
  is_enabled                   = true
  message_format               = "ONS_OPTIMIZED"
  body                         = "rag.vexibit.com has failed its health check for 10 minutes. On the VM: cd /opt/cra && docker compose ps && docker compose logs --tail 100 app"
}

# No data at all means the VM is off, the timer stopped, or it cannot reach OCI.
resource "oci_monitoring_alarm" "no_heartbeat" {
  compartment_id               = local.c
  metric_compartment_id        = local.c
  display_name                 = "cra-no-heartbeat"
  namespace                    = "cra_app"
  query                        = "health_up[10m].absent()"
  severity                     = "CRITICAL"
  pending_duration             = "PT15M"
  repeat_notification_duration = "PT6H"
  destinations                 = [oci_ons_notification_topic.alerts.id]
  is_enabled                   = true
  message_format               = "ONS_OPTIMIZED"
  body                         = "No health reports from the compliance-rag-agent VM for 15 minutes: the VM may be stopped, or cra-health.timer is not running."
}

resource "oci_monitoring_alarm" "memory_high" {
  count                        = var.instance_ocid == "" ? 0 : 1
  compartment_id               = local.c
  metric_compartment_id        = local.c
  display_name                 = "cra-memory-high"
  namespace                    = "oci_computeagent"
  query                        = "MemoryUtilization[5m]{resourceId = \"${var.instance_ocid}\"}.mean() > 90"
  severity                     = "WARNING"
  pending_duration             = "PT15M"
  repeat_notification_duration = "PT12H"
  destinations                 = [oci_ons_notification_topic.alerts.id]
  is_enabled                   = true
  message_format               = "ONS_OPTIMIZED"
  body                         = "Memory on the compliance-rag-agent VM has been above 90% for 15 minutes."
}

# --- backups ------------------------------------------------------------------

resource "oci_objectstorage_bucket" "backups" {
  compartment_id        = local.c
  namespace             = data.oci_objectstorage_namespace.ns.namespace
  name                  = var.backup_bucket
  access_type           = "NoPublicAccess"
  storage_tier          = "Standard"
  versioning            = "Disabled"
  object_events_enabled = false
}

# Lifecycle rules run as the Object Storage service, which needs its own permission.
resource "oci_identity_policy" "objectstorage_lifecycle" {
  compartment_id = local.c
  name           = "cra-objectstorage-lifecycle"
  description    = "Let Object Storage apply lifecycle rules (expire old backups)"
  statements = [
    "Allow service objectstorage-${var.region} to manage object-family in compartment id ${local.c}",
  ]
}

resource "oci_objectstorage_object_lifecycle_policy" "backups" {
  namespace = data.oci_objectstorage_namespace.ns.namespace
  bucket    = oci_objectstorage_bucket.backups.name

  rules {
    name        = "expire-daily-backups"
    action      = "DELETE"
    is_enabled  = true
    target      = "objects"
    time_amount = var.backup_retention_days
    time_unit   = "DAYS"
    object_name_filter {
      inclusion_prefixes = ["daily/"]
    }
  }

  depends_on = [oci_identity_policy.objectstorage_lifecycle]
}

# --- what the VM itself may do ------------------------------------------------

# Least privilege for the VM: post its own metric namespace, and create/read (not delete
# or overwrite) objects in the backup bucket. A compromised VM cannot wipe old backups;
# only the lifecycle rule removes them.
resource "oci_identity_policy" "vm_runtime" {
  compartment_id = local.c
  name           = "cra-vm-runtime"
  description    = "compliance-rag-agent VM: health metric and backups"
  statements = [
    "Allow dynamic-group ${var.dynamic_group} to use metrics in compartment id ${local.c} where target.metrics.namespace = 'cra_app'",
    "Allow dynamic-group ${var.dynamic_group} to read buckets in compartment id ${local.c} where target.bucket.name = '${var.backup_bucket}'",
    "Allow dynamic-group ${var.dynamic_group} to {OBJECT_CREATE, OBJECT_INSPECT, OBJECT_READ} in compartment id ${local.c} where target.bucket.name = '${var.backup_bucket}'",
    # cra-ops sync-cert: import and renew only the site certificate "cra-tls".
    "Allow dynamic-group ${var.dynamic_group} to inspect leaf-certificate-family in compartment id ${local.c}",
    "Allow dynamic-group ${var.dynamic_group} to manage leaf-certificate-family in compartment id ${local.c} where target.leaf-certificate.name = 'cra-tls'",
    # cra-a1-retry: email the owner (through cra-alerts) when the A1 VM launches.
    "Allow dynamic-group ${var.dynamic_group} to use ons-topics in compartment id ${local.c}",
    # OCI Run Command: the VM's agent may fetch and answer commands sent to this VM only.
    # What a command can do as root is limited by /etc/sudoers.d/cra-run (fixed checks).
    "Allow dynamic-group ${var.dynamic_group} to use instance-agent-command-execution-family in compartment id ${local.c} where request.instance.id = target.instance.id",
  ]
}
