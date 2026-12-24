#!/usr/bin/env bash
# Try to launch an Always Free Ampere A1 VM; run every few minutes by cra-a1-retry.timer.
#
# Free-tier A1 capacity is often "Out of host capacity"; it frees up at random times, so
# the launch is retried until it works. Authentication is the VM's instance principal
# (dynamic group + policy), so no API key is stored anywhere.
#
# Stays inside Always Free: one A1 instance, at most 4 OCPU / 24 GB, 50 GB boot volume.
# Stops for good (and disables its timer) once any A1 instance exists in the compartment.
set -euo pipefail

STATE_DIR=/var/lib/cra-a1
NAME=cra-a1
BOOT_GB=50
# OCPUs and GB of memory; one launch per run, alternating. 1/6 is far easier to get and
# can be resized up (stop, edit shape) once the instance exists.
SHAPES=("4 24" "2 12" "1 6")

mkdir -p "$STATE_DIR"
if [[ -f "$STATE_DIR/done" ]]; then
  echo "already done: $(cat "$STATE_DIR/done")"
  exit 0
fi

export OCI_CLI_AUTH=instance_principal
# One launch request per run and no CLI-side retries: OCI throttles LaunchInstance per
# tenant ("Too many requests for the tenant") when the CLI retries 429s in a burst.
NO_RETRY=(--no-retry)
export OCI_CLI_SUPPRESS_FILE_PERMISSIONS_WARNING=True
imds() { curl -fsS -H "Authorization: Bearer Oracle" "http://169.254.169.254/opc/v2/$1"; }

meta=$(imds instance/)
self_id=$(jq -r .id <<<"$meta")
compartment=$(jq -r .compartmentId <<<"$meta")
home_ad=$(jq -r .availabilityDomain <<<"$meta")
ssh_keys=$(jq -r '.metadata.ssh_authorized_keys // empty' <<<"$meta")

finish() {
  echo "$1" >"$STATE_DIR/done"
  echo "DONE: $1"
  systemctl disable --now cra-a1-retry.timer >/dev/null 2>&1 || true
}

# Email the owner through the cra-alerts topic (the same one the alarms use). Found by
# name, so no OCID is kept in the repo. A failure here never undoes the launch.
notify() {
  local topic
  topic=$(oci ons topic list "${NO_RETRY[@]}" --compartment-id "$compartment" --all \
    --query "data[?name=='cra-alerts'].\"topic-id\" | [0]" --raw-output 2>/dev/null || true)
  if [[ -z "$topic" || "$topic" == "null" ]]; then
    echo "no cra-alerts topic: launch not emailed" >&2
    return 0
  fi
  oci ons message publish "${NO_RETRY[@]}" --topic-id "$topic" \
    --title "rag.vexibit.com: Ampere A1 VM launched" --body "$1" >/dev/null 2>&1 \
    || echo "could not email the launch (check the cra-vm-runtime policy)" >&2 || true
}

# Never create a second A1 instance (Always Free allows 4 OCPU in total).
existing=$(oci compute instance list "${NO_RETRY[@]}" --compartment-id "$compartment" --all \
  --query "data[?shape=='VM.Standard.A1.Flex' && \"lifecycle-state\"!='TERMINATED' && \"lifecycle-state\"!='TERMINATING'].id | [0]" \
  --raw-output 2>/dev/null || true)
if [[ -n "$existing" && "$existing" != "null" ]]; then
  finish "A1 instance exists: $existing"
  exit 0
fi

# Subnet, image and ADs change rarely: look them up once a day, not every run.
lookups="$STATE_DIR/lookups"
if [[ ! -s "$lookups" ]] || [[ -n $(find "$lookups" -mmin +1440 2>/dev/null) ]]; then
  subnet=$(oci compute vnic-attachment list --compartment-id "$compartment" --instance-id "$self_id" \
    --query 'data[0]."subnet-id"' --raw-output)
  image=$(oci compute image list --compartment-id "$compartment" --operating-system "Oracle Linux" \
    --operating-system-version 9 --shape VM.Standard.A1.Flex --sort-by TIMECREATED \
    --sort-order DESC --limit 1 --query 'data[0].id' --raw-output)
  ad_list=$(oci iam availability-domain list --compartment-id "$compartment" \
    --query 'data[].name' --raw-output 2>/dev/null | jq -r '.[]' 2>/dev/null | paste -sd' ' || true)
  jq -n --arg s "$subnet" --arg i "$image" --arg a "${ad_list:-$home_ad}" \
    '{subnet: $s, image: $i, ads: $a}' >"$lookups"
fi
subnet=$(jq -r .subnet "$lookups")
image=$(jq -r .image "$lookups")
read -r -a ads <<<"$(jq -r .ads "$lookups")"
[[ ${#ads[@]} -gt 0 ]] || ads=("$home_ad")

# Alternate shape and AD across runs so each run sends a single launch request.
attempt=$(( $(cat "$STATE_DIR/attempt" 2>/dev/null || echo 0) + 1 ))
echo "$attempt" >"$STATE_DIR/attempt"
combos=()
for ad in "${ads[@]}"; do for shape in "${SHAPES[@]}"; do combos+=("$ad|$shape"); done; done
pick=${combos[$(( (attempt - 1) % ${#combos[@]} ))]}
ad=${pick%%|*}
read -r ocpus mem <<<"${pick#*|}"

keyfile=$(mktemp)
trap 'rm -f "$keyfile"' EXIT
printf '%s\n' "$ssh_keys" >"$keyfile"

echo "attempt $attempt: trying $ocpus OCPU / ${mem} GB in $ad"
if out=$(oci compute instance launch "${NO_RETRY[@]}" \
    --compartment-id "$compartment" --availability-domain "$ad" \
    --shape VM.Standard.A1.Flex \
    --shape-config "{\"ocpus\": $ocpus, \"memoryInGBs\": $mem}" \
    --image-id "$image" --subnet-id "$subnet" --assign-public-ip true \
    --boot-volume-size-in-gbs "$BOOT_GB" --display-name "$NAME" \
    --ssh-authorized-keys-file "$keyfile" \
    --query 'data.id' --raw-output 2>&1); then
  finish "launched $out ($ocpus OCPU / ${mem} GB, $ad)"
  notify "The free Ampere A1 VM launched after $attempt attempts: $ocpus OCPU / ${mem} GB in $ad (instance $out). The retry timer has stopped. Next: move the app onto it (bigger RAM, arm64 image is already built)."
  exit 0
fi
reason=$(grep -oE 'Out of host capacity|LimitExceeded|NotAuthorized[A-Za-z]*|"message": "[^"]*"' <<<"$out" | head -1)
echo "not yet: ${reason:-$(tail -c 300 <<<"$out")}"
# The latest answer, for /admin/usage (the health snapshot reads it).
printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${reason:-$(tail -c 200 <<<"$out" | tr '\n' ' ')}" \
  >"$STATE_DIR/last" || true
if grep -q 'NotAuthorized' <<<"$out"; then
  echo "the dynamic group or policy is missing; fix it and the next run retries" >&2
  exit 1
fi
