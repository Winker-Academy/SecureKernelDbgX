[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess) { throw 'Use an x64 PowerShell console.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script from an administrator PowerShell console.'
    }
} finally { $identity.Dispose() }

$backend = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'backend\ExdiKdSample.dll'))
foreach ($name in @('ExdiKdSample.dll', 'hvlib.dll', 'hvmm.sys', 'LiveCloudKd.exe')) {
    if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot "backend\$name"))) {
        throw "Missing backend component: $name"
    }
}
$active = @(Microsoft.PowerShell.Management\Get-Process -Name windbg,windbgx,EngHost,kd,LiveCloudKd,sk-broker -ErrorAction SilentlyContinue)
if ($active.Count) { throw 'Close existing debugger sessions before registering the backend.' }

Write-Output 'Registering the bundled LiveCloudKd EXDI server. Dismiss its Enigma banner if shown.'
$registration = Start-Process -FilePath "$env:SystemRoot\System32\regsvr32.exe" -ArgumentList ('"' + $backend + '"') -Wait -PassThru
if ($registration.ExitCode -ne 0) { throw "Backend registration failed with exit code $($registration.ExitCode)." }

$registered = [Microsoft.Win32.Registry]::ClassesRoot.OpenSubKey('CLSID\{67030926-1754-4FDA-9788-7F731CBDAE42}\InprocServer32')
try { $path = if ($registered) { ([string]$registered.GetValue('')).Trim('"') } else { '' } }
finally { if ($registered) { $registered.Dispose() } }
if (-not $path -or -not [string]::Equals([IO.Path]::GetFullPath($path), $backend, [StringComparison]::OrdinalIgnoreCase)) {
    throw "The registered COM server points to $path"
}

$parameters = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey('SOFTWARE\LiveCloudKd\Parameters')
try {
    $parameters.SetValue('VmId', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
    if ($parameters.GetValue('ReadMethod') -eq $null) {
        $parameters.SetValue('ReadMethod', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
    }
} finally { $parameters.Dispose() }

$service = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\hvmm')
if ($service) {
    try { $driverType = $service.GetValue('Type') } finally { $service.Dispose() }
    if ($driverType -ne 1) { throw 'The existing hvmm service is not a kernel driver.' }
    $driver = Join-Path $PSScriptRoot 'backend\hvmm.sys'
    & "$env:SystemRoot\System32\sc.exe" config hvmm binPath= "\??\$driver"
    if ($LASTEXITCODE -ne 0) { throw 'Failed to update the hvmm driver path.' }
} else {
    Write-Warning 'The hvmm driver service is absent. Start the bundled LiveCloudKd.exe once to initialize it.'
}
Write-Output 'Backend registration complete.'
