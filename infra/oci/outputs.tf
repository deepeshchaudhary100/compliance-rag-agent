output "alerts_topic_id" {
  value = oci_ons_notification_topic.alerts.id
}

output "backup_bucket" {
  value = "${data.oci_objectstorage_namespace.ns.namespace}/${oci_objectstorage_bucket.backups.name}"
}

output "next_steps" {
  value = "Confirm the subscription email from OCI, then on the VM: curl -fsSL https://raw.githubusercontent.com/deepeshchaudhary100/compliance-rag-agent/main/deploy/ops-setup.sh | sudo bash"
}
