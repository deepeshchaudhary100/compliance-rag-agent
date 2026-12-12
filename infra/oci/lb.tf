# Always Free flexible load balancer (10 Mbps) in front of the VM, so the OCI WAF can
# inspect traffic. TLS: Caddy on the VM keeps getting Let's Encrypt certificates (HTTP-01
# through the load balancer's port 80), cra-ops sync-cert copies the certificate into OCI
# Certificates as "cra-tls", and the HTTPS listener uses it (new versions are picked up
# automatically). The load balancer re-encrypts to Caddy on 443.

locals {
  lb_on    = var.enable_lb && var.instance_ocid != ""
  https_on = local.lb_on && var.tls_certificate_ocid != ""
}

resource "oci_load_balancer_load_balancer" "web" {
  count          = local.lb_on ? 1 : 0
  compartment_id = local.c
  display_name   = "cra-lb"
  shape          = "flexible"
  subnet_ids     = [data.oci_core_vnic.vm[0].subnet_id]
  is_private     = false

  network_security_group_ids = [oci_core_network_security_group.lb[0].id]

  shape_details {
    minimum_bandwidth_in_mbps = 10
    maximum_bandwidth_in_mbps = 10
  }
}

resource "oci_load_balancer_backend_set" "http" {
  count            = local.lb_on ? 1 : 0
  load_balancer_id = oci_load_balancer_load_balancer.web[0].id
  name             = "caddy-http"
  policy           = "ROUND_ROBIN"

  health_checker {
    protocol = "TCP"
    port     = 80
  }
}

resource "oci_load_balancer_backend" "http" {
  count            = local.lb_on ? 1 : 0
  load_balancer_id = oci_load_balancer_load_balancer.web[0].id
  backendset_name  = oci_load_balancer_backend_set.http[0].name
  ip_address       = data.oci_core_vnic.vm[0].private_ip_address
  port             = 80
}

resource "oci_load_balancer_backend_set" "https" {
  count            = local.lb_on ? 1 : 0
  load_balancer_id = oci_load_balancer_load_balancer.web[0].id
  name             = "caddy-https"
  policy           = "ROUND_ROBIN"

  health_checker {
    protocol = "TCP"
    port     = 443
  }

  # Traffic to Caddy stays encrypted inside the VCN; Caddy's certificate is for the
  # public name, so the private-IP hop is not verified.
  ssl_configuration {
    verify_peer_certificate = false
    protocols               = ["TLSv1.2", "TLSv1.3"]
  }
}

resource "oci_load_balancer_backend" "https" {
  count            = local.lb_on ? 1 : 0
  load_balancer_id = oci_load_balancer_load_balancer.web[0].id
  backendset_name  = oci_load_balancer_backend_set.https[0].name
  ip_address       = data.oci_core_vnic.vm[0].private_ip_address
  port             = 443
}

resource "oci_load_balancer_listener" "http" {
  count                    = local.lb_on ? 1 : 0
  load_balancer_id         = oci_load_balancer_load_balancer.web[0].id
  name                     = "http"
  default_backend_set_name = oci_load_balancer_backend_set.http[0].name
  port                     = 80
  protocol                 = "HTTP"
}

resource "oci_load_balancer_listener" "https" {
  count                    = local.https_on ? 1 : 0
  load_balancer_id         = oci_load_balancer_load_balancer.web[0].id
  name                     = "https"
  default_backend_set_name = oci_load_balancer_backend_set.https[0].name
  port                     = 443
  protocol                 = "HTTP"

  ssl_configuration {
    certificate_ids         = [var.tls_certificate_ocid]
    verify_peer_certificate = false
    protocols               = ["TLSv1.2", "TLSv1.3"]
    server_order_preference = "ENABLED"
  }
}
