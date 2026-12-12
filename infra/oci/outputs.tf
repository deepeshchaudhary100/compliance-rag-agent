output "alerts_topic_id" {
  value = oci_ons_notification_topic.alerts.id
}

output "backup_bucket" {
  value = "${data.oci_objectstorage_namespace.ns.namespace}/${oci_objectstorage_bucket.backups.name}"
}

output "next_steps" {
  value = "Confirm the subscription email from OCI, then on the VM: curl -fsSL https://raw.githubusercontent.com/deepeshchaudhary100/compliance-rag-agent/main/deploy/ops-setup.sh | sudo bash"
}

output "bastion_id" {
  value = try(oci_bastion_bastion.ssh[0].id, null)
}

output "bastion_private_ip" {
  description = "Allow port 22 on the VM from this address only."
  value       = try(oci_bastion_bastion.ssh[0].private_endpoint_ip_address, null)
}

output "vm_private_ip" {
  value = try(data.oci_core_vnic.vm[0].private_ip_address, null)
}

output "lb_public_ip" {
  description = "Point rag.vexibit.com (A record) here to put the WAF in front."
  value       = try([for ip in oci_load_balancer_load_balancer.web[0].ip_address_details : ip.ip_address if ip.is_public][0], null)
}

output "vm_nsg_id" {
  description = "Attach to the VM's primary VNIC (Console: instance > Networking > NSGs)."
  value       = try(oci_core_network_security_group.vm[0].id, null)
}
