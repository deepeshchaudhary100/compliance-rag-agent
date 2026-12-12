# OCI WAF on the load balancer (Always Free: one WAF, 10M requests/month).
# Enforced at once: a per-IP rate limit and a block on common scanner paths.
# The OWASP-style protection rules start in CHECK mode (log only): they inspect request
# bodies, and uploads (policies, snapshots) could trip them, so they are switched to
# blocking after a week of clean logs.

data "oci_waf_protection_capabilities" "recommended" {
  count          = local.lb_on ? 1 : 0
  compartment_id = local.c
  group_tag      = ["Recommended"]
}

resource "oci_waf_web_app_firewall_policy" "web" {
  count          = local.lb_on ? 1 : 0
  compartment_id = local.c
  display_name   = "cra-waf-policy"

  actions {
    name = "allow"
    type = "ALLOW"
  }

  actions {
    name = "log-only"
    type = "CHECK"
  }

  actions {
    name = "block-403"
    type = "RETURN_HTTP_RESPONSE"
    code = 403
    body {
      type = "STATIC_TEXT"
      text = "Forbidden"
    }
    headers {
      name  = "Content-Type"
      value = "text/plain"
    }
  }

  actions {
    name = "too-many-429"
    type = "RETURN_HTTP_RESPONSE"
    code = 429
    body {
      type = "STATIC_TEXT"
      text = "Too many requests. Please wait a minute and try again."
    }
    headers {
      name  = "Content-Type"
      value = "text/plain"
    }
  }

  request_access_control {
    default_action_name = "allow"

    rules {
      type               = "ACCESS_CONTROL"
      name               = "block-scanner-paths"
      action_name        = "block-403"
      condition_language = "JMESPATH"
      # Dotfiles (.env, .git) except ACME challenges, and common CMS/admin probes.
      condition = "(starts_with(http.request.url.path, '/.') && !starts_with(http.request.url.path, '/.well-known/')) || starts_with(http.request.url.path, '/wp-') || starts_with(http.request.url.path, '/phpmyadmin') || starts_with(http.request.url.path, '/cgi-bin')"
    }
  }

  request_rate_limiting {
    rules {
      type        = "REQUEST_RATE_LIMITING"
      name        = "per-ip"
      action_name = "too-many-429"

      configurations {
        period_in_seconds          = 60
        requests_limit             = var.waf_rate_limit_per_minute
        action_duration_in_seconds = 60
      }
    }
  }

  request_protection {
    body_inspection_size_limit_in_bytes = 8192

    rules {
      type                       = "PROTECTION"
      name                       = "recommended-detect"
      action_name                = "log-only"
      is_body_inspection_enabled = true

      dynamic "protection_capabilities" {
        for_each = data.oci_waf_protection_capabilities.recommended[0].protection_capability_collection[0].items
        content {
          key     = protection_capabilities.value.key
          version = protection_capabilities.value.version
        }
      }
    }
  }
}

resource "oci_waf_web_app_firewall" "lb" {
  count                      = local.lb_on ? 1 : 0
  compartment_id             = local.c
  display_name               = "cra-waf"
  backend_type               = "LOAD_BALANCER"
  load_balancer_id           = oci_load_balancer_load_balancer.web[0].id
  web_app_firewall_policy_id = oci_waf_web_app_firewall_policy.web[0].id
}
