# Origin lock: the load balancer and the VM share one subnet and its security list, so
# narrowing the security list would cut the load balancer off too. Instead:
#   - "cra-lb" NSG (on the load balancer): HTTP/HTTPS from the internet
#   - "cra-vm" NSG (attached to the VM's VNIC): HTTP/HTTPS only from the cra-lb NSG
# and the security list's 0.0.0.0/0 rules for 80/443 are removed, so nobody can reach
# Caddy on the VM's public IP and skip the WAF. SSH stays on the security list rule for
# the bastion.

data "oci_core_subnet" "vm" {
  count     = local.lb_on ? 1 : 0
  subnet_id = data.oci_core_vnic.vm[0].subnet_id
}

resource "oci_core_network_security_group" "lb" {
  count          = local.lb_on ? 1 : 0
  compartment_id = local.c
  vcn_id         = data.oci_core_subnet.vm[0].vcn_id
  display_name   = "cra-lb"
}

resource "oci_core_network_security_group_security_rule" "lb_in" {
  for_each                  = local.lb_on ? toset(["80", "443"]) : toset([])
  network_security_group_id = oci_core_network_security_group.lb[0].id
  direction                 = "INGRESS"
  protocol                  = "6"
  source_type               = "CIDR_BLOCK"
  source                    = "0.0.0.0/0"
  description               = "Web traffic to the load balancer (WAF)"

  tcp_options {
    destination_port_range {
      min = tonumber(each.key)
      max = tonumber(each.key)
    }
  }
}

resource "oci_core_network_security_group_security_rule" "lb_out" {
  count                     = local.lb_on ? 1 : 0
  network_security_group_id = oci_core_network_security_group.lb[0].id
  direction                 = "EGRESS"
  protocol                  = "6"
  destination_type          = "NETWORK_SECURITY_GROUP"
  destination               = oci_core_network_security_group.vm[0].id
  description               = "Load balancer to Caddy on the VM"
}

resource "oci_core_network_security_group" "vm" {
  count          = local.lb_on ? 1 : 0
  compartment_id = local.c
  vcn_id         = data.oci_core_subnet.vm[0].vcn_id
  display_name   = "cra-vm"
}

resource "oci_core_network_security_group_security_rule" "vm_in" {
  for_each                  = local.lb_on ? toset(["80", "443"]) : toset([])
  network_security_group_id = oci_core_network_security_group.vm[0].id
  direction                 = "INGRESS"
  protocol                  = "6"
  source_type               = "NETWORK_SECURITY_GROUP"
  source                    = oci_core_network_security_group.lb[0].id
  description               = "Only the load balancer reaches Caddy"

  tcp_options {
    destination_port_range {
      min = tonumber(each.key)
      max = tonumber(each.key)
    }
  }
}
