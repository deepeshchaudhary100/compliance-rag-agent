"""Turn `terraform show -json` output and Cloud Asset Inventory exports into the snapshot shape.

Both are read as data only: nothing in them is executed or fetched. Resource types the
audit does not check are skipped; a field with an unexpected shape is a SnapshotError.
"""

import json
import re
from collections.abc import Iterator
from typing import Any

FULL_SCOPES = {"cloud-platform": "https://www.googleapis.com/auth/cloud-platform"}
_PROJECT = re.compile(r"projects/([a-z][a-z0-9-]{4,28}[a-z0-9])(?:/|$)")
SECURE_SSL_MODES = {"ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"}


class ImportShapeError(ValueError):
    """An export field does not have the shape its format documents."""


def detect(parsed: Any) -> str:
    """'terraform', 'assets' or 'snapshot' (this project's own format)."""
    if isinstance(parsed, list):
        return "assets"
    if isinstance(parsed, dict):
        if "format_version" in parsed and ("values" in parsed or "planned_values" in parsed):
            return "terraform"
        if "asset_type" in parsed or "assetType" in parsed:
            return "assets"
    return "snapshot"


def parse_lines(text: str) -> list[dict]:
    """Newline-delimited JSON, as `gcloud asset export` writes it."""
    rows = []
    for n, line in enumerate(text.splitlines(), 1):
        if line.strip():
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ImportShapeError(f"line {n} is not JSON: {exc.msg}") from exc
    return rows


def _list(value: Any, what: str) -> list:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ImportShapeError(f"{what} should be a list")
    return value


def _dict(value: Any, what: str) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ImportShapeError(f"{what} should be an object")
    return value


def _first(value: Any, what: str) -> dict:
    """Terraform nested blocks are lists of one object."""
    items = _list(value, what)
    return _dict(items[0], what) if items else {}


def _scope(s: str) -> str:
    return FULL_SCOPES.get(s, s)


def _empty() -> dict:
    return {
        "project_id": "unknown-project",
        "firewall_rules": [],
        "project_iam": [],
        "buckets": [],
        "service_account_keys": [],
        "networks": [],
        "subnetworks": [],
        "instances": [],
        "sql_instances": [],
        "bigquery_datasets": [],
        "gke_clusters": [],
        "kms_keys": [],
    }


def _days(duration: Any) -> float | None:
    """A protobuf Duration as Terraform and Cloud Asset write it ("7776000s"), in days."""
    if not isinstance(duration, str) or not duration.endswith("s"):
        return None
    try:
        return float(duration[:-1]) / 86400
    except ValueError:
        return None


def _key_ring(path: str) -> str:
    """'projects/p/locations/l/keyRings/r[/cryptoKeys/k]' -> 'r'."""
    parts = path.split("/")
    return parts[parts.index("keyRings") + 1] if "keyRings" in parts[:-1] else ""


def _merge_iam(bindings: list[dict], role: str, members: list[str]) -> None:
    for b in bindings:
        if b["role"] == role:
            b["members"] += [m for m in members if m not in b["members"]]
            return
    bindings.append({"role": role, "members": list(members)})


# --- terraform show -json -------------------------------------------------------------


def _modules(module: dict) -> Iterator[dict]:
    yield module
    for child in _list(module.get("child_modules"), "child_modules"):
        yield from _modules(_dict(child, "child module"))


def from_terraform(parsed: dict) -> dict:
    root = _dict(
        _dict(parsed.get("values") or parsed.get("planned_values"), "values").get("root_module"),
        "root_module",
    )
    out = _empty()
    buckets: dict[str, dict] = {}
    datasets: dict[str, dict] = {}
    projects: list[str] = []
    for module in _modules(root):
        for res in _list(module.get("resources"), "resources"):
            res = _dict(res, "resource")
            if res.get("mode", "managed") != "managed" and res.get("type") != "google_project":
                continue
            v = _dict(res.get("values"), f"{res.get('address', 'resource')} values")
            kind = res.get("type", "")
            if v.get("project"):
                projects.append(v["project"])
            _terraform_resource(kind, v, out, buckets, datasets, projects)
    out["buckets"] = list(buckets.values())
    out["bigquery_datasets"] = list(datasets.values())
    if projects:
        out["project_id"] = projects[0]
    return out


def _bucket(buckets: dict, name: str) -> dict:
    name = name.removeprefix("b/")
    return buckets.setdefault(name, {"name": name, "iam_bindings": []})


def _dataset(datasets: dict, name: str) -> dict:
    name = name.rsplit("/", 1)[-1]
    return datasets.setdefault(name, {"name": name, "members": []})


def _terraform_resource(kind, v, out, buckets, datasets, projects) -> None:  # noqa: C901
    match kind:
        case "google_project":
            if v.get("project_id"):
                projects.insert(0, v["project_id"])
        case "google_compute_firewall":
            out["firewall_rules"].append(
                {
                    "name": v.get("name", ""),
                    "direction": v.get("direction") or "INGRESS",
                    "source_ranges": _list(v.get("source_ranges"), "source_ranges"),
                    "allowed": [
                        {"protocol": a.get("protocol", ""), "ports": _list(a.get("ports"), "ports")}
                        for a in (_dict(x, "allow") for x in _list(v.get("allow"), "allow"))
                    ],
                    "target_tags": _list(v.get("target_tags"), "target_tags"),
                    "description": v.get("description") or "",
                    "disabled": bool(v.get("disabled")),
                }
            )
        case "google_project_iam_binding":
            _merge_iam(out["project_iam"], v.get("role", ""), _list(v.get("members"), "members"))
        case "google_project_iam_member":
            _merge_iam(out["project_iam"], v.get("role", ""), [v.get("member", "")])
        case "google_project_iam_policy":
            policy = json.loads(v.get("policy_data") or "{}")
            for b in _list(policy.get("bindings"), "bindings"):
                _merge_iam(
                    out["project_iam"], b.get("role", ""), _list(b.get("members"), "members")
                )
        case "google_storage_bucket":
            b = _bucket(buckets, v.get("name", ""))
            b["uniform_bucket_level_access"] = bool(v.get("uniform_bucket_level_access"))
            b["public_access_prevention"] = v.get("public_access_prevention") or "inherited"
            b["cmek"] = bool(_first(v.get("encryption"), "encryption").get("default_kms_key_name"))
        case "google_storage_bucket_iam_binding":
            b = _bucket(buckets, v.get("bucket", ""))
            _merge_iam(b["iam_bindings"], v.get("role", ""), _list(v.get("members"), "members"))
        case "google_storage_bucket_iam_member":
            b = _bucket(buckets, v.get("bucket", ""))
            _merge_iam(b["iam_bindings"], v.get("role", ""), [v.get("member", "")])
        case "google_service_account_key":
            sa = (v.get("service_account_id") or "").rsplit("/", 1)[-1]
            if v.get("valid_after"):
                out["service_account_keys"].append(
                    {
                        "service_account": sa,
                        "key_type": "USER_MANAGED",
                        "valid_after": v["valid_after"],
                    }
                )
        case "google_compute_network":
            out["networks"].append(
                {
                    "name": v.get("name", ""),
                    "auto_create_subnetworks": bool(v.get("auto_create_subnetworks")),
                }
            )
        case "google_compute_subnetwork":
            out["subnetworks"].append(
                {
                    "name": v.get("name", ""),
                    "network": (v.get("network") or "").rsplit("/", 1)[-1],
                    "flow_logs": bool(_list(v.get("log_config"), "log_config")),
                }
            )
        case "google_compute_instance":
            shielded = _first(v.get("shielded_instance_config"), "shielded_instance_config")
            metadata = _dict(v.get("metadata"), "metadata")
            nics = [
                _dict(n, "network_interface")
                for n in _list(v.get("network_interface"), "network_interface")
            ]
            out["instances"].append(
                {
                    "name": v.get("name", ""),
                    "service_accounts": [
                        {
                            "email": a.get("email", ""),
                            "scopes": [_scope(s) for s in _list(a.get("scopes"), "scopes")],
                        }
                        for a in (
                            _dict(x, "service_account")
                            for x in _list(v.get("service_account"), "service_account")
                        )
                    ],
                    "public_ip": any(_list(n.get("access_config"), "access_config") for n in nics),
                    "can_ip_forward": bool(v.get("can_ip_forward")),
                    "serial_port_enabled": str(metadata.get("serial-port-enable", "")).lower()
                    in {"true", "1"},
                    "shielded_secure_boot": bool(shielded.get("enable_secure_boot", True)),
                    "gke_node": "goog-gke-node" in _dict(v.get("labels"), "labels"),
                }
            )
        case "google_sql_database_instance":
            settings = _first(v.get("settings"), "settings")
            ip = _first(settings.get("ip_configuration"), "ip_configuration")
            backup = _first(settings.get("backup_configuration"), "backup_configuration")
            out["sql_instances"].append(
                {
                    "name": v.get("name", ""),
                    "public_ip": bool(ip.get("ipv4_enabled", True)),
                    "authorized_networks": [
                        _dict(n, "authorized_networks").get("value", "")
                        for n in _list(ip.get("authorized_networks"), "authorized_networks")
                    ],
                    "require_ssl": bool(ip.get("require_ssl"))
                    or ip.get("ssl_mode") in SECURE_SSL_MODES,
                    "backups_enabled": bool(backup.get("enabled")),
                    "cmek": bool(v.get("encryption_key_name")),
                }
            )
        case "google_bigquery_dataset":
            ds = _dataset(datasets, v.get("dataset_id", ""))
            enc = _first(
                v.get("default_encryption_configuration"), "default_encryption_configuration"
            )
            ds["cmek"] = bool(enc.get("kms_key_name"))
            for entry in _list(v.get("access"), "access"):
                entry = _dict(entry, "access")
                for key in ("special_group", "iam_member"):
                    if entry.get(key):
                        ds["members"].append(entry[key])
        case "google_container_cluster":
            private = _first(v.get("private_cluster_config"), "private_cluster_config")
            man = _list(
                v.get("master_authorized_networks_config"), "master_authorized_networks_config"
            )
            cidrs = None
            if man:
                blocks = _list(
                    _dict(man[0], "master_authorized_networks_config").get("cidr_blocks"),
                    "cidr_blocks",
                )
                cidrs = [_dict(b, "cidr_blocks").get("cidr_block", "") for b in blocks]
            shielded = v.get("enable_shielded_nodes")
            out["gke_clusters"].append(
                {
                    "name": v.get("name", ""),
                    "autopilot": bool(v.get("enable_autopilot")),
                    "workload_identity": bool(
                        _first(v.get("workload_identity_config"), "workload_identity_config").get(
                            "workload_pool"
                        )
                    ),
                    "shielded_nodes": shielded is None or bool(shielded),  # provider default on
                    "network_policy": bool(
                        _first(v.get("network_policy"), "network_policy").get("enabled")
                    )
                    or v.get("datapath_provider") == "ADVANCED_DATAPATH",
                    "public_endpoint": not private.get("enable_private_endpoint"),
                    "authorized_networks": cidrs,
                }
            )
        case "google_kms_crypto_key":
            out["kms_keys"].append(
                {
                    "name": v.get("name", ""),
                    "key_ring": _key_ring(v.get("key_ring") or "") or (v.get("key_ring") or ""),
                    "purpose": v.get("purpose") or "ENCRYPT_DECRYPT",
                    "rotation_days": _days(v.get("rotation_period")),
                }
            )
        case "google_bigquery_dataset_iam_member":
            _dataset(datasets, v.get("dataset_id", ""))["members"].append(v.get("member", ""))
        case "google_bigquery_dataset_iam_binding":
            _dataset(datasets, v.get("dataset_id", ""))["members"] += _list(
                v.get("members"), "members"
            )


# --- Cloud Asset Inventory --------------------------------------------------------------


def from_assets(rows: list) -> dict:
    """Rows of `gcloud asset export` (snake_case) or `gcloud asset list --format=json`
    (camelCase), resource and IAM-policy content types mixed; rows of one asset merge."""
    merged: dict[str, dict] = {}
    for row in rows:
        row = _dict(row, "asset")
        name = row.get("name", "")
        m = merged.setdefault(name, {"type": "", "data": {}, "bindings": []})
        m["type"] = row.get("asset_type") or row.get("assetType") or m["type"]
        resource = _dict(row.get("resource"), "resource")
        m["data"].update(_dict(resource.get("data"), "resource.data"))
        policy = _dict(row.get("iam_policy") or row.get("iamPolicy"), "iam_policy")
        m["bindings"] += [_dict(b, "binding") for b in _list(policy.get("bindings"), "bindings")]
    out = _empty()
    projects = []
    for name, m in merged.items():
        found = _PROJECT.search(name)
        if found:
            projects.append(found.group(1))
        _asset(name, m["type"], m["data"], m["bindings"], out, projects)
    if projects:
        out["project_id"] = projects[0]
    return out


def _bindings(bindings: list[dict]) -> list[dict]:
    out: list[dict] = []
    for b in bindings:
        _merge_iam(out, b.get("role", ""), _list(b.get("members"), "members"))
    return out


def _asset(name, kind, d, bindings, out, projects) -> None:  # noqa: C901
    short = name.rsplit("/", 1)[-1]
    match kind:
        case "cloudresourcemanager.googleapis.com/Project":
            if d.get("projectId"):
                projects.insert(0, d["projectId"])
            for b in _bindings(bindings):
                _merge_iam(out["project_iam"], b["role"], b["members"])
        case "compute.googleapis.com/Firewall":
            out["firewall_rules"].append(
                {
                    "name": d.get("name", short),
                    "direction": d.get("direction") or "INGRESS",
                    "source_ranges": _list(d.get("sourceRanges"), "sourceRanges"),
                    "allowed": [
                        {
                            "protocol": a.get("IPProtocol", ""),
                            "ports": _list(a.get("ports"), "ports"),
                        }
                        for a in (_dict(x, "allowed") for x in _list(d.get("allowed"), "allowed"))
                    ],
                    "target_tags": _list(d.get("targetTags"), "targetTags"),
                    "description": d.get("description") or "",
                    "disabled": bool(d.get("disabled")),
                }
            )
        case "storage.googleapis.com/Bucket":
            iam = _dict(d.get("iamConfiguration"), "iamConfiguration")
            out["buckets"].append(
                {
                    "name": d.get("name", short),
                    "iam_bindings": _bindings(bindings),
                    "uniform_bucket_level_access": bool(
                        _dict(iam.get("uniformBucketLevelAccess"), "uniformBucketLevelAccess").get(
                            "enabled"
                        )
                    ),
                    "public_access_prevention": (
                        iam.get("publicAccessPrevention") or "inherited"
                    ).lower(),
                    "cmek": bool(_dict(d.get("encryption"), "encryption").get("defaultKmsKeyName")),
                }
            )
        case "iam.googleapis.com/ServiceAccountKey":
            sa = name.split("/serviceAccounts/", 1)[-1].split("/", 1)[0]
            if d.get("validAfterTime") and d.get("keyType"):
                out["service_account_keys"].append(
                    {
                        "service_account": sa,
                        "key_type": d["keyType"],
                        "valid_after": d["validAfterTime"],
                    }
                )
        case "compute.googleapis.com/Network":
            out["networks"].append(
                {
                    "name": d.get("name", short),
                    "auto_create_subnetworks": bool(d.get("autoCreateSubnetworks")),
                }
            )
        case "compute.googleapis.com/Subnetwork":
            log = _dict(d.get("logConfig"), "logConfig")
            out["subnetworks"].append(
                {
                    "name": d.get("name", short),
                    "network": (d.get("network") or "").rsplit("/", 1)[-1],
                    "flow_logs": bool(log.get("enable") or d.get("enableFlowLogs")),
                }
            )
        case "compute.googleapis.com/Instance":
            items = _list(_dict(d.get("metadata"), "metadata").get("items"), "metadata.items")
            meta = {
                i.get("key"): i.get("value") for i in (_dict(x, "metadata item") for x in items)
            }
            shielded = _dict(d.get("shieldedInstanceConfig"), "shieldedInstanceConfig")
            nics = [
                _dict(n, "networkInterfaces")
                for n in _list(d.get("networkInterfaces"), "networkInterfaces")
            ]
            out["instances"].append(
                {
                    "name": d.get("name", short),
                    "service_accounts": [
                        {
                            "email": a.get("email", ""),
                            "scopes": [_scope(s) for s in _list(a.get("scopes"), "scopes")],
                        }
                        for a in (
                            _dict(x, "serviceAccounts")
                            for x in _list(d.get("serviceAccounts"), "serviceAccounts")
                        )
                    ],
                    "public_ip": any(_list(n.get("accessConfigs"), "accessConfigs") for n in nics),
                    "can_ip_forward": bool(d.get("canIpForward")),
                    "serial_port_enabled": str(meta.get("serial-port-enable", "")).lower()
                    in {"true", "1"},
                    "shielded_secure_boot": bool(shielded.get("enableSecureBoot", True)),
                    "gke_node": "goog-gke-node" in _dict(d.get("labels"), "labels"),
                }
            )
        case "sqladmin.googleapis.com/Instance":
            settings = _dict(d.get("settings"), "settings")
            ip = _dict(settings.get("ipConfiguration"), "ipConfiguration")
            backup = _dict(settings.get("backupConfiguration"), "backupConfiguration")
            out["sql_instances"].append(
                {
                    "name": d.get("name", short),
                    "public_ip": bool(ip.get("ipv4Enabled", True)),
                    "authorized_networks": [
                        _dict(n, "authorizedNetworks").get("value", "")
                        for n in _list(ip.get("authorizedNetworks"), "authorizedNetworks")
                    ],
                    "require_ssl": bool(ip.get("requireSsl"))
                    or ip.get("sslMode") in SECURE_SSL_MODES,
                    "backups_enabled": bool(backup.get("enabled")),
                    "cmek": bool(
                        _dict(
                            d.get("diskEncryptionConfiguration"), "diskEncryptionConfiguration"
                        ).get("kmsKeyName")
                    ),
                }
            )
        case "container.googleapis.com/Cluster":
            # Asset data is protobuf JSON: a false boolean is left out, so a block that is
            # present without "enabled" means off; a block that is absent is unknown (safe).
            private = _dict(d.get("privateClusterConfig"), "privateClusterConfig")
            man = _dict(d.get("masterAuthorizedNetworksConfig"), "masterAuthorizedNetworksConfig")
            network = _dict(d.get("networkConfig"), "networkConfig")
            policy_known = "networkPolicy" in d or "networkConfig" in d
            out["gke_clusters"].append(
                {
                    "name": d.get("name", short),
                    "autopilot": bool(_dict(d.get("autopilot"), "autopilot").get("enabled")),
                    "workload_identity": bool(
                        _dict(d.get("workloadIdentityConfig"), "workloadIdentityConfig").get(
                            "workloadPool"
                        )
                    ),
                    "shielded_nodes": "shieldedNodes" not in d
                    or bool(_dict(d.get("shieldedNodes"), "shieldedNodes").get("enabled")),
                    "network_policy": not policy_known
                    or bool(_dict(d.get("networkPolicy"), "networkPolicy").get("enabled"))
                    or network.get("datapathProvider") == "ADVANCED_DATAPATH",
                    "public_endpoint": not private.get("enablePrivateEndpoint"),
                    "authorized_networks": [
                        _dict(b, "cidrBlocks").get("cidrBlock", "")
                        for b in _list(man.get("cidrBlocks"), "cidrBlocks")
                    ]
                    if man.get("enabled")
                    else None,
                }
            )
        case "cloudkms.googleapis.com/CryptoKey":
            out["kms_keys"].append(
                {
                    "name": short,
                    "key_ring": _key_ring(name),
                    "purpose": d.get("purpose") or "ENCRYPT_DECRYPT",
                    "rotation_days": _days(d.get("rotationPeriod")),
                }
            )
        case "bigquery.googleapis.com/Dataset":
            ref = _dict(d.get("datasetReference"), "datasetReference")
            members = []
            for entry in _list(d.get("access"), "access"):
                entry = _dict(entry, "access")
                members += [entry[k] for k in ("specialGroup", "iamMember") if entry.get(k)]
            for b in _bindings(bindings):
                members += b["members"]
            enc = _dict(d.get("defaultEncryptionConfiguration"), "defaultEncryptionConfiguration")
            out["bigquery_datasets"].append(
                {
                    "name": ref.get("datasetId", short),
                    "members": members,
                    "cmek": bool(enc.get("kmsKeyName")),
                }
            )
