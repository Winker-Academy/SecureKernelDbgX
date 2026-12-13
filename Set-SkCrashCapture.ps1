[CmdletBinding()]
param([switch]$Restore)
$ErrorActionPreference = 'Stop'
$directory = Join-Path $PSScriptRoot 'artifacts\crash-dumps'
$backup = Join-Path $directory 'wer-settings-backup.json'
$subkey = 'SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\EngHost.exe'
$machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
try {
    if ($Restore) {
        if (-not (Test-Path -LiteralPath $backup)) { throw 'No saved crash-capture configuration to restore.' }
        $saved = Microsoft.PowerShell.Management\Get-Content -LiteralPath $backup -Raw | ConvertFrom-Json
        $key = $machine.CreateSubKey($subkey)
        try {
            foreach ($entry in $saved.Values) {
                if ($entry.Exists) {
                    $kind = [Microsoft.Win32.RegistryValueKind][Enum]::Parse([Microsoft.Win32.RegistryValueKind], [string]$entry.Kind)
                    $value = $entry.Value
                    if ($kind -eq [Microsoft.Win32.RegistryValueKind]::DWord) { $value = [int]$value }
                    if ($kind -eq [Microsoft.Win32.RegistryValueKind]::QWord) { $value = [long]$value }
                    if ($kind -eq [Microsoft.Win32.RegistryValueKind]::Binary) { $value = [byte[]]$value }
                    if ($kind -eq [Microsoft.Win32.RegistryValueKind]::MultiString) { $value = [string[]]$value }
                    $key.SetValue([string]$entry.Name, $value, $kind)
                } else { $key.DeleteValue([string]$entry.Name, $false) }
            }
            $empty = $key.ValueCount -eq 0 -and $key.SubKeyCount -eq 0
        } finally { $key.Dispose() }
        if (-not $saved.KeyExisted -and $empty) { $machine.DeleteSubKey($subkey, $false) }
        # Keep an audit copy; a later enable creates a fresh backup.
        Microsoft.PowerShell.Management\Move-Item -LiteralPath $backup -Destination ($backup + '.restored-' + [Guid]::NewGuid().ToString('N'))
        Write-Output 'Previous EngHost.exe crash-capture settings restored.'
        return
    }
    [IO.Directory]::CreateDirectory($directory) | Out-Null
    if (-not (Test-Path -LiteralPath $backup)) {
        $key = $machine.OpenSubKey($subkey)
        try {
            $values = foreach ($name in @('DumpFolder', 'DumpType', 'DumpCount')) {
                $exists = $null -ne $key -and $key.GetValueNames() -contains $name
                [pscustomobject]@{
                    Name = $name; Exists = $exists
                    Kind = if ($exists) { $key.GetValueKind($name).ToString() } else { $null }
                    Value = if ($exists) { $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } else { $null }
                }
            }
            [pscustomobject]@{KeyExisted=($null -ne $key); Values=@($values)} | ConvertTo-Json -Depth 5 |
                Microsoft.PowerShell.Management\Set-Content -LiteralPath $backup -Encoding UTF8
        } finally { if ($key) { $key.Dispose() } }
    }
    $key = $machine.CreateSubKey($subkey)
    try {
        $key.SetValue('DumpFolder', $directory, [Microsoft.Win32.RegistryValueKind]::ExpandString)
        $key.SetValue('DumpType', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
        $key.SetValue('DumpCount', 3, [Microsoft.Win32.RegistryValueKind]::DWord)
    } finally { $key.Dispose() }
    Write-Output "EngHost minidumps enabled: $directory"
    Write-Output 'After diagnosis: .\Set-SkCrashCapture.ps1 -Restore'
} finally { $machine.Dispose() }
