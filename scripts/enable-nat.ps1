# Enables IPv4 forwarding and a NAT that maps the stack's 10.200.0.2
# address out the physical NIC. Run this from an elevated PowerShell
# after rustnet-daemon has created the RustNet adapter.

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "Run this script from an elevated PowerShell."
    exit 1
}

$existing = @(Get-NetNat -ErrorAction SilentlyContinue)
$ours = $existing | Where-Object { $_.Name -eq "RustNetNat" }
if ($ours) {
    Write-Host "RustNetNat is already configured for $($ours.InternalIPInterfaceAddressPrefix)."
    exit 0
}
if ($existing.Count -gt 0) {
    Write-Host "Another Windows NAT already exists. This PC can usually have only one NetNat,"
    Write-Host "which is often created by WSL or Hyper-V:"
    $existing | Format-Table Name, InternalIPInterfaceAddressPrefix -AutoSize
    Write-Host "Remove that NAT, or extend it so 10.200.0.0/24 is covered, then re-run this script."
    Write-Host "cargo test does not need NAT. Live ping, UDP, and HTTP do."
    exit 1
}

$adapter = Get-NetAdapter -Name "RustNet" -ErrorAction SilentlyContinue
if (-not $adapter) {
    Write-Error "Adapter RustNet was not found. Start rustnet-daemon from an elevated shell so it can create the adapter, then re-run this script."
    exit 1
}

Set-NetIPInterface -InterfaceAlias "RustNet" -AddressFamily IPv4 -Forwarding Enabled

$route = Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
    Where-Object { $_.InterfaceAlias -ne "RustNet" } |
    Sort-Object RouteMetric, InterfaceMetric |
    Select-Object -First 1
if (-not $route) {
    Write-Error "No IPv4 default route was found on a physical interface."
    exit 1
}

Set-NetIPInterface -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4 -Forwarding Enabled
New-NetNat -Name "RustNetNat" -InternalIPInterfaceAddressPrefix "10.200.0.0/24" | Out-Null
Write-Host "NAT is up. Packets from 10.200.0.2 leave through '$($route.InterfaceAlias)'."
