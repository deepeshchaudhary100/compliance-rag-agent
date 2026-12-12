# OCI Bastion (Always Free, up to 5 per tenancy) so SSH no longer needs port 22 open to
# the internet. Created only when instance_ocid is set. Sessions are short-lived (max 3 h)
# and tied to an SSH public key you give when creating one, so the bastion itself holds
# no standing access. After a successful test, the VM's security list rule for port 22 is
# narrowed from 0.0.0.0/0 to the bastion's private IP (see README.md, "SSH via Bastion").

data "oci_core_vnic_attachments" "vm" {
  count          = var.instance_ocid == "" ? 0 : 1
  compartment_id = local.c
  instance_id    = var.instance_ocid
}

data "oci_core_vnic" "vm" {
  count   = var.instance_ocid == "" ? 0 : 1
  vnic_id = data.oci_core_vnic_attachments.vm[0].vnic_attachments[0].vnic_id
}

resource "oci_bastion_bastion" "ssh" {
  count            = var.instance_ocid == "" ? 0 : 1
  name             = "craBastion"
  bastion_type     = "STANDARD"
  compartment_id   = local.c
  target_subnet_id = data.oci_core_vnic.vm[0].subnet_id
  # Sessions still need IAM sign-in and your key; narrow this to your own IP range if it
  # is stable.
  client_cidr_block_allow_list = var.bastion_client_cidrs
  max_session_ttl_in_seconds   = 10800
}
