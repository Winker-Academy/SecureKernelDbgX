[CmdletBinding(DefaultParameterSetName = 'Inspect')]
param(
    [Parameter(ParameterSetName = 'WinHv', Mandatory = $true)]
    [switch]$WinHv,
    [Parameter(ParameterSetName = 'Restore', Mandatory = $true)]
    [switch]$Restore
)
$ErrorActionPreference = 'Stop'
$registryPath = 'SOFTWARE\LiveCloudKd\Parameters'
$backupPath = Join-Path $PSScriptRoot 'artifacts\sk-readmethod-backup.json'
$root = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::LocalMachine,
    [Microsoft.Win32.RegistryView]::Registry64)
try {
    $write = $WinHv -or $Restore
    if ($write) {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            $principal = [Security.Principal.WindowsPrincipal]::new($identity)
            if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
                throw 'Run this command from an elevated administrator PowerShell console.'
            }
        } finally { $identity.Dispose() }
        $brokers = @(Microsoft.PowerShell.Management\Get-Process -Name 'sk-broker' -ErrorAction SilentlyContinue)
        if ($brokers.Count) { throw 'Close WinDbg and stop sk-broker before changing ReadMethod.' }
    }
    $key = $root.OpenSubKey($registryPath, [bool]$write)
    if (-not $key) { throw "Missing HKLM\$registryPath" }
    try {
        if ($key.GetValueKind('ReadMethod') -ne [Microsoft.Win32.RegistryValueKind]::DWord) {
            throw 'ReadMethod is missing or is not REG_DWORD.'
        }
        $current = [int]$key.GetValue('ReadMethod')
        if (-not $write) {
            Write-Output "ReadMethod=$current (0=WinHv hypercalls, 1=hvmm internal)"
            if ([IO.File]::Exists($backupPath)) { Write-Output "Backup: $backupPath" }
            return
        }
        if ($WinHv) {
            if (-not [IO.File]::Exists($backupPath)) {
                $json = @{ OriginalReadMethod = $current; RegistryPath = "HKLM\$registryPath" } |
                    Microsoft.PowerShell.Utility\ConvertTo-Json -Compress
                [IO.File]::WriteAllText($backupPath, $json, [Text.Encoding]::UTF8)
            }
            $key.SetValue('ReadMethod', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
            Write-Output "ReadMethod: $current -> 0 (WinHv). Backup: $backupPath"
        } else {
            if (-not [IO.File]::Exists($backupPath)) { throw "Backup missing: $backupPath" }
            $backup = [IO.File]::ReadAllText($backupPath, [Text.Encoding]::UTF8) |
                Microsoft.PowerShell.Utility\ConvertFrom-Json
            if ($backup.RegistryPath -ne "HKLM\$registryPath" -or
                $backup.OriginalReadMethod -notin @(0, 1, 2)) { throw 'Invalid backup contents.' }
            $original = [int]$backup.OriginalReadMethod
            $key.SetValue('ReadMethod', $original, [Microsoft.Win32.RegistryValueKind]::DWord)
            Write-Output "ReadMethod: $current -> $original (restored)."
        }
    } finally { $key.Dispose() }
} finally { $root.Dispose() }
