[CmdletBinding()]
param([switch]$Restore, [string]$DllPath)
$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess) { throw 'Use x64 PowerShell.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    if (-not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script from an administrator PowerShell console.'
    }
} finally { $identity.Dispose() }
$root = 'SOFTWARE\Classes\CLSID\{67030926-1754-4FDA-9788-7F731CBDAE42}'
$backup = Join-Path $PSScriptRoot 'artifacts\backend-elevation-backup.json'
$dll = if ($DllPath) { [IO.Path]::GetFullPath($DllPath) } else { [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'artifacts\sk.dll')) }
$machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
try {
    $cls = $machine.OpenSubKey($root, $true)
    if (-not $cls) { throw 'Register the LiveCloudKd backend first.' }
    try {
        if ($Restore) {
            $saved = Microsoft.PowerShell.Management\Get-Content -LiteralPath $backup -Raw | ConvertFrom-Json
            foreach ($entry in $saved.Values) {
                $key = $machine.CreateSubKey([string]$entry.Path)
                try {
                    if ($entry.Exists) {
                        $kind = [Microsoft.Win32.RegistryValueKind][Enum]::Parse([Microsoft.Win32.RegistryValueKind], [string]$entry.Kind)
                        $value = $entry.Value
                        if ($kind -eq [Microsoft.Win32.RegistryValueKind]::DWord) { $value = [int]$value }
                        $key.SetValue([string]$entry.Name, $value, $kind)
                    } else { $key.DeleteValue([string]$entry.Name, $false) }
                } finally { $key.Dispose() }
            }
            $elevation = $cls.OpenSubKey('Elevation')
            try { $empty = $elevation -and $elevation.ValueCount -eq 0 -and $elevation.SubKeyCount -eq 0 }
            finally { if ($elevation) { $elevation.Dispose() } }
            if (-not $saved.ElevationExisted -and $empty) { $cls.DeleteSubKey('Elevation') }
            Microsoft.PowerShell.Management\Move-Item -LiteralPath $backup -Destination ($backup + '.restored-' + [Guid]::NewGuid().ToString('N'))
            Write-Output 'Previous backend elevation registration restored. The updated transport requires elevation registration to connect.'
            return
        }
        if (-not [IO.File]::Exists($dll)) { throw 'Build sk.dll first.' }
        if (-not [IO.File]::Exists($backup)) {
            $elevation = $cls.OpenSubKey('Elevation')
            $existed = $null -ne $elevation
            if ($elevation) { $elevation.Dispose() }
            $values = foreach ($spec in @(@($root, 'LocalizedString'), @(($root + '\Elevation'), 'Enabled'))) {
                $key = $machine.OpenSubKey($spec[0])
                try {
                    $exists = $key -and $key.GetValueNames() -contains $spec[1]
                    [pscustomobject]@{Path=$spec[0]; Name=$spec[1]; Exists=[bool]$exists;
                        Kind=if($exists){$key.GetValueKind($spec[1]).ToString()}else{$null};
                        Value=if($exists){$key.GetValue($spec[1], $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}else{$null}}
                } finally { if ($key) { $key.Dispose() } }
            }
            [pscustomobject]@{ElevationExisted=$existed; Values=@($values)} | ConvertTo-Json -Depth 6 |
                Microsoft.PowerShell.Management\Set-Content -LiteralPath $backup -Encoding UTF8
        }
        $cls.SetValue('LocalizedString', ('@' + $dll + ',-101'), [Microsoft.Win32.RegistryValueKind]::String)
        $elevation = $cls.CreateSubKey('Elevation')
        try { $elevation.SetValue('Enabled', 1, [Microsoft.Win32.RegistryValueKind]::DWord) }
        finally { $elevation.Dispose() }
        Write-Output "Backend COM elevation configured. Backup: $backup"
    } finally { $cls.Dispose() }
} finally { $machine.Dispose() }
