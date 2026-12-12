<#
.SYNOPSIS
  SSH to the VM through OCI Bastion with one command (Windows PowerShell).

.DESCRIPTION
  Reuses an active Bastion session or creates one (port forwarding to port 22, up to
  3 hours), then connects with ssh. Authentication to OCI uses a short-lived session
  token from `oci session authenticate` (browser sign-in), so no long-lived API key is
  stored on this computer.

  First run asks for the bastion OCID and the VM's private IP and saves them (not
  secrets) to ~/.oci/cra-bastion.json.

.EXAMPLE
  .\bastion-ssh.ps1
  .\bastion-ssh.ps1 -Command "cd /opt/cra && docker compose ps"
#>
param(
  [string]$Key = "$HOME\.ssh\cra-vm.key",
  [string]$Region = "ap-hyderabad-1",
  [string]$OciProfile = "cra",
  [string]$User = "opc",
  [string]$Command = ""
)
# Native commands report through $LASTEXITCODE. In Windows PowerShell 5.1, "Stop" would
# turn any stderr line (such as the CLI's Python deprecation warning) into a fatal error.
$ErrorActionPreference = "Continue"
$env:PYTHONWARNINGS = "ignore"
$env:SUPPRESS_LABEL_WARNING = "True"

# Oracle's installer puts oci.exe in ~\bin, which a new window may not have on PATH yet.
if (-not (Get-Command oci -ErrorAction SilentlyContinue) -and (Test-Path "$HOME\bin\oci.exe")) {
  $env:Path += ";$HOME\bin"
}
if (-not (Get-Command oci -ErrorAction SilentlyContinue)) {
  throw "OCI CLI not found. Install it first (see deploy/README.md, 'SSH via Bastion')."
}
if (-not (Test-Path $Key)) { throw "SSH key not found: $Key" }
if (-not (Get-Command ssh -ErrorAction SilentlyContinue)) { throw "OpenSSH client not found." }

# --- settings (OCIDs and private IPs are identifiers, not secrets) ----------------
$conf = Join-Path $HOME ".oci\cra-bastion.json"
if (Test-Path $conf) {
  $cfg = Get-Content $conf -Raw | ConvertFrom-Json
} else {
  New-Item -ItemType Directory -Force -Path (Split-Path $conf) | Out-Null
  $cfg = [pscustomobject]@{
    bastion_id = Read-Host "Bastion OCID (ocid1.bastion...)"
    target_ip  = Read-Host "VM private IP"
  }
  $cfg | ConvertTo-Json | Set-Content $conf
}

# --- fast path: a cached Bastion session with time left needs no OCI CLI at all ----
# Each `oci` call starts Python (several seconds on Windows) and validate + list made
# every command slow. SSH through Bastion only needs the session id and the SSH key.
$cache = Join-Path $HOME ".oci\cra-bastion-session.json"
$ssh = (Get-Command ssh).Source

# Builds ssh arguments only. ssh itself runs at script level: inside a function its
# output would become the function's return value and lose the terminal.
function Get-SshArgs([string]$SessionId) {
  $bastionHost = "$SessionId@host.bastion.$Region.oci.oraclecloud.com"
  $proxy = "`"$ssh`" -i `"$Key`" -o StrictHostKeyChecking=accept-new -W %h:%p -p 22 $bastionHost"
  $a = @("-i", $Key, "-o", "ProxyCommand=$proxy", "-o", "ServerAliveInterval=30",
    "-o", "ConnectTimeout=20", "$User@$($cfg.target_ip)")
  if ($Command) { $a += $Command }
  return ,$a
}

if (Test-Path $cache) {
  $c = Get-Content $cache -Raw | ConvertFrom-Json
  if ($c.target_ip -eq $cfg.target_ip -and
      ([DateTimeOffset]::Parse($c.expires) - [DateTimeOffset]::UtcNow).TotalMinutes -gt 10) {
    $sshArgs = Get-SshArgs $c.id
    & $ssh @sshArgs
    if ($LASTEXITCODE -ne 255) { exit $LASTEXITCODE }
    Write-Host "Cached Bastion session did not answer; checking with OCI..."
  }
  Remove-Item $cache -ErrorAction SilentlyContinue
}

# --- OCI sign-in: short-lived token, refreshed or renewed when needed -------------
$auth = @("--auth", "security_token", "--profile", $OciProfile, "--region", $Region)
& oci session validate --profile $OciProfile 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
  & oci session refresh --profile $OciProfile 2>$null | Out-Null
  if ($LASTEXITCODE -ne 0) {
    Write-Host "Opening the browser to sign in to OCI..."
    & oci session authenticate --region $Region --profile-name $OciProfile
    if ($LASTEXITCODE -ne 0) { throw "OCI sign-in failed." }
  }
}

function Invoke-Oci([string[]]$OciArgs) {
  $out = & oci @OciArgs @auth 2>$null
  if ($LASTEXITCODE -ne 0) { throw "oci $($OciArgs -join ' ') failed." }
  if ($out) { return ($out | Out-String | ConvertFrom-Json) }
}

# --- reuse a session with at least 10 minutes left, or create one ----------------
$sessions = Invoke-Oci @("bastion", "session", "list", "--bastion-id", $cfg.bastion_id,
  "--session-lifecycle-state", "ACTIVE", "--all")
$now = [DateTimeOffset]::UtcNow
$session = $sessions.data | Where-Object {
  $_."target-resource-details"."target-resource-private-ip-address" -eq $cfg.target_ip -and
  $_."display-name" -like "cra-ssh-*" -and
  ([DateTimeOffset]::Parse($_."time-created").AddSeconds($_."session-ttl-in-seconds") - $now).TotalMinutes -gt 10
} | Select-Object -First 1

if (-not $session) {
  $pub = Join-Path $env:TEMP "cra-bastion-key.pub"
  & ssh-keygen -y -f $Key | Set-Content -Encoding ascii $pub
  Write-Host "Creating a Bastion session (about 30 seconds)..."
  $created = Invoke-Oci @("bastion", "session", "create-port-forwarding",
    "--bastion-id", $cfg.bastion_id,
    "--display-name", "cra-ssh-$(Get-Date -Format yyyyMMdd-HHmm)",
    "--ssh-public-key-file", $pub, "--key-type", "PUB",
    "--target-private-ip", $cfg.target_ip, "--target-port", "22",
    "--session-ttl", "10800")
  Remove-Item $pub -ErrorAction SilentlyContinue
  $id = $created.data.id
  for ($i = 0; $i -lt 40; $i++) {
    Start-Sleep -Seconds 3
    $session = (Invoke-Oci @("bastion", "session", "get", "--session-id", $id)).data
    if ($session."lifecycle-state" -eq "ACTIVE") { break }
    if ($session."lifecycle-state" -in @("FAILED", "DELETED")) { throw "Session $($session.'lifecycle-state')." }
  }
  if ($session."lifecycle-state" -ne "ACTIVE") { throw "Session did not become active in time." }
}

# --- remember the session for the fast path, then connect ---------------------------
$expires = [DateTimeOffset]::Parse($session."time-created").AddSeconds($session."session-ttl-in-seconds")
[pscustomobject]@{ id = $session.id; target_ip = $cfg.target_ip; expires = $expires.ToString("o") } |
  ConvertTo-Json | Set-Content $cache
$sshArgs = Get-SshArgs $session.id
# A new session can take a little while after ACTIVE before it forwards; retry on
# ssh's connection-failure code (255) only.
for ($try = 1; $try -le 4; $try++) {
  & $ssh @sshArgs
  $code = $LASTEXITCODE
  if ($code -ne 255) { exit $code }
  Write-Host "Bastion not forwarding yet (attempt $try of 4); retrying in 15 seconds..."
  Start-Sleep -Seconds 15
}
exit $code
