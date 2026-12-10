# Enables IPv4 forwarding and a NAT that maps the stack's 10.200.0.2
# address out the physical NIC, and gives the RustNet adapter the IPv6
# address fd00:200::1/64 with an on-link route. Run this from an elevated
# PowerShell after rustnet-daemon has created the RustNet adapter.
#
# IPv6 has no NAT here. Live IPv6 works when Windows can forward between
# this adapter and an interface that already has IPv6. Neighbor
# advertisements from the stack (fd00:200::2) make Windows deliver those
# packets into the fake card.

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "Run this script from an elevated PowerShell."
    exit 1
}

$adapter = Get-NetAdapter -Name "RustNet" -ErrorAction SilentlyContinue
if (-not $adapter) {
    Write-Error "Adapter RustNet was not found. Start rustnet-daemon from an elevated shell so it can create the adapter, then re-run this script."
    exit 1
}

$haveV6 = Get-NetIPAddress -InterfaceAlias "RustNet" -AddressFamily IPv6 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -eq "fd00:200::1" }
if (-not $haveV6) {
    New-NetIPAddress -InterfaceAlias "RustNet" -AddressFamily IPv6 -IPAddress "fd00:200::1" -PrefixLength 64 | Out-Null
}
$onLink = Get-NetRoute -InterfaceAlias "RustNet" -DestinationPrefix "fd00:200::/64" -AddressFamily IPv6 -ErrorAction SilentlyContinue
if (-not $onLink) {
    New-NetRoute -InterfaceAlias "RustNet" -DestinationPrefix "fd00:200::/64" -NextHop "::" -AddressFamily IPv6 | Out-Null
}
Set-NetIPInterface -InterfaceAlias "RustNet" -AddressFamily IPv6 -Forwarding Enabled
$v6default = Get-NetRoute -DestinationPrefix "::/0" -AddressFamily IPv6 -ErrorAction SilentlyContinue |
    Where-Object { $_.InterfaceAlias -ne "RustNet" } |
    Sort-Object RouteMetric, InterfaceMetric |
    Select-Object -First 1
if ($v6default) {
    Set-NetIPInterface -InterfaceIndex $v6default.InterfaceIndex -AddressFamily IPv6 -Forwarding Enabled
    Write-Host "IPv6: RustNet is fd00:200::1/64, fd00:200::2 is on-link, forwarding uses '$($v6default.InterfaceAlias)'."
} else {
    Write-Host "IPv6: RustNet is fd00:200::1/64 and fd00:200::2 is on-link."
    Write-Host "No IPv6 default route was found, so public IPv6 stays on this machine until one exists."
}

$route = Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
    Where-Object { $_.InterfaceAlias -ne "RustNet" } |
    Sort-Object RouteMetric, InterfaceMetric |
    Select-Object -First 1
if (-not $route) {
    Write-Error "No IPv4 default route was found on a physical interface."
    exit 1
}

# A restarted daemon creates a new adapter. Forwarding does not survive that,
# even when the NAT object is still present.
Set-NetIPInterface -InterfaceAlias "RustNet" -AddressFamily IPv4 -Forwarding Enabled
Set-NetIPInterface -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4 -Forwarding Enabled

$existing = @(Get-NetNat -ErrorAction SilentlyContinue)
$ours = $existing | Where-Object { $_.Name -eq "RustNetNat" }
if ($ours) {
    Write-Host "RustNetNat is already configured for $($ours.InternalIPInterfaceAddressPrefix)."
    Write-Host "IPv4 forwarding is on for RustNet and '$($route.InterfaceAlias)'."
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

New-NetNat -Name "RustNetNat" -InternalIPInterfaceAddressPrefix "10.200.0.0/24" | Out-Null
Write-Host "NAT is up. Packets from 10.200.0.2 leave through '$($route.InterfaceAlias)'."
