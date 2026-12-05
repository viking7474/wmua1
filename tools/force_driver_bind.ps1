# force_driver_bind.ps1 - Force-bind the WinRa1n/libusbK package to the
# supported DFU/PongoOS hardware IDs when those devices are present.
#
# This intentionally touches ONLY:
#   USB\VID_05AC&PID_1227  (DFU)
#   USB\VID_05AC&PID_1338
#   USB\VID_05AC&PID_4141  (PongoOS)
#
# Run elevated. The driver package must already be trusted/installed by
# tools\fix_driver.cmd. -Watch keeps observing for a later PongoOS enumeration
# and force-binds the same package if Windows chooses another driver.
#
# Usage examples:
#   powershell -ExecutionPolicy Bypass -File tools\force_driver_bind.ps1 -Inf .\driver_kit\libusbK\winra1n_mobile_device.inf
#   powershell -ExecutionPolicy Bypass -File tools\force_driver_bind.ps1 -Inf .\driver_kit\libusbK\winra1n_mobile_device.inf -Watch

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Inf,

    [switch]$Watch,

    [ValidateRange(200, 5000)]
    [int]$PollMs = 500
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$TargetPids = @('1227', '1338', '4141')
$TargetPattern = '^USB\\VID_05AC&PID_(1227|1338|4141)(?:&|\\|$)'
$InstallFlagForce = 0x00000001
$InstallFlagNonInteractive = 0x00000004

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-DevicePropertyValue {
    param(
        [Parameter(Mandatory = $true)] [string]$InstanceId,
        [Parameter(Mandatory = $true)] [string]$KeyName
    )

    try {
        $property = Get-PnpDeviceProperty -InstanceId $InstanceId -KeyName $KeyName -ErrorAction Stop
        if ($null -eq $property.Data) { return '' }
        return [string]$property.Data
    }
    catch {
        return ''
    }
}

function Get-TargetDevices {
    @(Get-PnpDevice -PresentOnly -ErrorAction Stop | Where-Object {
        $_.InstanceId -match $TargetPattern -and $_.InstanceId -notmatch '&MI_'
    })
}

function Get-TargetState {
    param([Parameter(Mandatory = $true)] $Device)

    [pscustomobject]@{
        InstanceId = [string]$Device.InstanceId
        FriendlyName = [string]$Device.FriendlyName
        Status = [string]$Device.Status
        Inf = Get-DevicePropertyValue -InstanceId $Device.InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath'
        Provider = Get-DevicePropertyValue -InstanceId $Device.InstanceId -KeyName 'DEVPKEY_Device_DriverProvider'
        Service = Get-DevicePropertyValue -InstanceId $Device.InstanceId -KeyName 'DEVPKEY_Device_Service'
        Class = [string]$Device.Class
    }
}

function Test-LibusbKBinding {
    param([Parameter(Mandatory = $true)] $State)

    return ($State.Provider -match '(?i)libusbK') -or
           ($State.Service -match '(?i)^libusbK') -or
           ($State.Class -match '(?i)libusbK')
}

function Get-HardwareIdFromInstance {
    param([Parameter(Mandatory = $true)] [string]$InstanceId)

    $match = [regex]::Match($InstanceId, '^USB\\VID_05AC&PID_(1227|1338|4141)', 'IgnoreCase')
    if (-not $match.Success) {
        throw "Refusing unexpected device instance: $InstanceId"
    }
    return ('USB\VID_05AC&PID_' + $match.Groups[1].Value.ToUpperInvariant())
}

if (-not (Test-Administrator)) {
    throw 'Administrator rights are required. Run from an elevated PowerShell/Command Prompt or use tools\fix_driver.cmd.'
}

$InfPath = (Resolve-Path -LiteralPath $Inf -ErrorAction Stop).Path
if ([IO.Path]::GetExtension($InfPath) -ne '.inf') {
    throw "Expected an INF file: $InfPath"
}

$infText = [IO.File]::ReadAllText($InfPath)
if ($infText -notmatch '(?i)libusbK') {
    throw 'Refusing INF: libusbK marker not found.'
}
foreach ($pid in $TargetPids) {
    if ($infText -notmatch ('(?i)VID_05AC&PID_' + $pid)) {
        throw "Refusing INF: target USB\VID_05AC&PID_$pid is missing."
    }
}

if (-not ('WinRain.NativeDriverUpdate' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace WinRain
{
    public static class NativeDriverUpdate
    {
        [DllImport("newdev.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool UpdateDriverForPlugAndPlayDevicesW(
            IntPtr hwndParent,
            string hardwareId,
            string fullInfPath,
            uint installFlags,
            [MarshalAs(UnmanagedType.Bool)] out bool rebootRequired);

        public static bool Force(string hardwareId, string fullInfPath, uint installFlags, out bool rebootRequired)
        {
            bool ok = UpdateDriverForPlugAndPlayDevicesW(
                IntPtr.Zero, hardwareId, fullInfPath, installFlags, out rebootRequired);
            if (!ok)
                throw new Win32Exception(Marshal.GetLastWin32Error(),
                    "UpdateDriverForPlugAndPlayDevices failed for " + hardwareId);
            return true;
        }
    }
}
'@
}

function Invoke-ForceBind {
    param([Parameter(Mandatory = $true)] $State)

    $hardwareId = Get-HardwareIdFromInstance -InstanceId $State.InstanceId
    Write-Host ("[driver-bind] forcing {0} -> {1}" -f $hardwareId, [IO.Path]::GetFileName($InfPath))

    $rebootRequired = $false
    [WinRain.NativeDriverUpdate]::Force(
        $hardwareId,
        $InfPath,
        [uint32]($InstallFlagForce -bor $InstallFlagNonInteractive),
        [ref]$rebootRequired
    ) | Out-Null

    Start-Sleep -Milliseconds 700
    $current = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
        Where-Object { $_.InstanceId -eq $State.InstanceId } |
        Select-Object -First 1

    if ($null -eq $current) {
        Write-Host '[driver-bind] device re-enumerated during update; waiting for the next observation.'
        return
    }

    $after = Get-TargetState -Device $current
    Write-Host ("[driver-bind] now: provider='{0}' service='{1}' class='{2}' inf='{3}' status='{4}'" -f
        $after.Provider, $after.Service, $after.Class, $after.Inf, $after.Status)

    if (-not (Test-LibusbKBinding -State $after)) {
        throw "Driver update completed but the active binding is not reported as libusbK for $hardwareId."
    }

    if ($rebootRequired) {
        Write-Warning 'Windows reports that a reboot is required to finish the driver update.'
    }
}

function Invoke-Scan {
    $devices = Get-TargetDevices
    if ($devices.Count -eq 0) {
        Write-Host '[driver-bind] no target DFU/PongoOS device is currently present.'
        return
    }

    foreach ($device in $devices) {
        $state = Get-TargetState -Device $device
        $hardwareId = Get-HardwareIdFromInstance -InstanceId $state.InstanceId
        Write-Host ("[driver-bind] {0}: provider='{1}' service='{2}' class='{3}' inf='{4}' status='{5}'" -f
            $hardwareId, $state.Provider, $state.Service, $state.Class, $state.Inf, $state.Status)

        if (Test-LibusbKBinding -State $state) {
            Write-Host '[driver-bind] binding already reports libusbK; no change.'
            continue
        }

        Invoke-ForceBind -State $state
    }
}

Invoke-Scan

if ($Watch) {
    Write-Host "[driver-bind] watching target PIDs every $PollMs ms. Press Ctrl+C to stop."
    $lastSummary = ''
    while ($true) {
        Start-Sleep -Milliseconds $PollMs
        $devices = Get-TargetDevices
        $summary = ($devices | ForEach-Object { $_.InstanceId } | Sort-Object) -join '|'
        if ($summary -ne $lastSummary) {
            $lastSummary = $summary
            Invoke-Scan
            continue
        }

        # A driver can change without an instance-ID change. Re-check known
        # target nodes and force only when the active binding is no longer libusbK.
        foreach ($device in $devices) {
            $state = Get-TargetState -Device $device
            if (-not (Test-LibusbKBinding -State $state)) {
                Invoke-ForceBind -State $state
            }
        }
    }
}
