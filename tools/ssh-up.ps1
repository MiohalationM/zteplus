# Ensure the SSH service on the BE5100 (SR7100) is running, then optionally exec ssh.
# The device has no writable /etc, so a reboot can leave dropbear down; this
# wrapper starts it over the LAN-only Telnet shell first (the SR7420 pattern).
param(
    [string]$RouterHost = "192.168.5.1",
    [string]$User = $env:ROUTER_SSH_USER,
    [string]$KeyFile = (Join-Path $PSScriptRoot "..\keys\be5100_ed25519"),
    [string]$TelnetPassword = $(if ($env:BE5100_TELNET_PW) { $env:BE5100_TELNET_PW } else { "" }),
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$SshArgs
)

$ErrorActionPreference = "Stop"
$py = if ($env:ZTEPLUS_PYTHON) { $env:ZTEPLUS_PYTHON } else { "python" }
$knownHosts = Join-Path $PSScriptRoot "..\keys\known_hosts"

function Test-Port([string]$HostName, [int]$Port, [int]$TimeoutMs = 1200) {
    $client = New-Object Net.Sockets.TcpClient
    try {
        $task = $client.BeginConnect($HostName, $Port, $null, $null)
        return ($task.AsyncWaitHandle.WaitOne($TimeoutMs) -and $client.Connected)
    } catch { return $false } finally { $client.Close() }
}

if (Test-Port $RouterHost 22) {
    Write-Host "[i] ssh already listening"
} else {
    if (-not $TelnetPassword) {
        throw "port 22 is down and no Telnet password supplied (set BE5100_TELNET_PW)"
    }
    Write-Host "[*] port 22 down, starting the service over Telnet"
    & $py (Join-Path $PSScriptRoot "zsh_run.py") --host $RouterHost --password $TelnetPassword --cmd "/Plugin/ssh32/start.sh" | Out-Null
    for ($i = 0; $i -lt 20; $i++) {
        if (Test-Port $RouterHost 22) { break }
        Start-Sleep -Milliseconds 500
    }
    if (-not (Test-Port $RouterHost 22)) { throw "ssh service did not come up" }
    Write-Host "[+] ssh is up"
}

if ($SshArgs) {
    $profilePath = Join-Path $PSScriptRoot "..\work\zteplus\ssh.config"
    if (!$User -and !$PSBoundParameters.ContainsKey('KeyFile') -and
        $RouterHost -eq '192.168.5.1' -and (Test-Path -LiteralPath $profilePath -PathType Leaf)) {
        & ssh -F $profilePath $RouterHost @SshArgs
    } else {
        if (!$User) { $User = 'root' }
        & ssh -i $KeyFile -o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$knownHosts" -o IdentitiesOnly=yes "$User@$RouterHost" @SshArgs
    }
}
