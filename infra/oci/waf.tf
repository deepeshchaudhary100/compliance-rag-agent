# OCI WAF on the load balancer (Always Free: one WAF, 10M requests/month).
# Enforced at once: a per-IP rate limit and a block on common scanner paths.
# The Recommended protection rules (SQL injection, XSS, ...) block on URL, query and
# headers, and only log on request bodies, where uploads could trip them.

data "oci_waf_protection_capabilities" "recommended" {
  count          = local.lb_on ? 1 : 0
  compartment_id = local.c
  group_tag      = ["Recommended"]
}

# Extra SQL injection checks the Recommended set lets through on a plain query string
# (tautologies such as `' OR 1=1--`, stacked `; DROP TABLE`): libinjection (942100) and
# OWASP CRS SQLi rules. Looked up by key, so a key this region lacks is just skipped.
data "oci_waf_protection_capabilities" "sqli" {
  for_each          = local.lb_on ? toset(var.waf_extra_sqli_keys) : toset([])
  compartment_id    = local.c
  key               = each.value
  is_latest_version = [true]
}

locals {
  waf_sqli_extra = flatten([
    for d in data.oci_waf_protection_capabilities.sqli :
    d.protection_capability_collection[0].items
  ])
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

    # SQL injection, XSS and the rest of the Recommended set, on the URL, query and
    # headers: blocked.
    rules {
      # Not on /auth/: Google's OAuth callback carries scope URLs in the query, which
      # these rules read as an attack (the app checks the signed state there itself).
      type                       = "PROTECTION"
      name                       = "recommended-block"
      condition_language         = "JMESPATH"
      condition                  = "!starts_with(http.request.url.path, '/auth/')"
      action_name                = var.waf_block_protections ? "block-403" : "log-only"
      is_body_inspection_enabled = false

      dynamic "protection_capabilities" {
        for_each = data.oci_waf_protection_capabilities.recommended[0].protection_capability_collection[0].items
        content {
          key     = protection_capabilities.value.key
          version = protection_capabilities.value.version
        }
      }
    }

    # Extra SQLi checks on the URL, query and headers only (bodies stay log-only above).
    dynamic "rules" {
      for_each = length(local.waf_sqli_extra) > 0 ? [1] : []
      content {
        # Not on /auth/: Google's OAuth callback carries scope URLs in the query, which
        # these rules read as an attack (the app checks the signed state there itself).
        type                       = "PROTECTION"
        name                       = "sqli-extra-block"
        condition_language         = "JMESPATH"
        condition                  = "!starts_with(http.request.url.path, '/auth/')"
        action_name                = var.waf_block_protections ? "block-403" : "log-only"
        is_body_inspection_enabled = false

        dynamic "protection_capabilities" {
          for_each = local.waf_sqli_extra
          content {
            key     = protection_capabilities.value.key
            version = protection_capabilities.value.version
          }
        }
      }
    }

    # The same rules on request bodies are logged only: uploaded policies and config
    # snapshots legitimately contain text that looks like SQL or script.
    rules {
      type                       = "PROTECTION"
      name                       = "recommended-body-detect"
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
