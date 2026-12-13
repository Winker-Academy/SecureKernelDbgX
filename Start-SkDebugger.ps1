[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$VmName,
    [string]$WinDbgPath,
    [string]$EngineDirectory,
    [string]$NtBase,
    [string]$AdapterPath,
    [switch]$Launch,
    [switch]$CaptureCrash
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Paths.ps1')
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Open an elevated PowerShell console for the Hyper-V preflight. This script does not elevate itself or disable UAC.'
    }
} finally { $identity.Dispose() }
$dll = if ($AdapterPath) {
    if ([IO.Path]::IsPathRooted($AdapterPath)) {
        [IO.Path]::GetFullPath($AdapterPath)
    } else {
        [IO.Path]::GetFullPath((Join-Path $PSScriptRoot $AdapterPath))
    }
} else {
    [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'artifacts\sk.dll'))
}
if (-not (Test-Path -LiteralPath $dll)) { throw "Adapter DLL missing: $dll" }
if ($dll.IndexOfAny([char[]]'",;') -ge 0) { throw 'Move the build to a path without quotes, commas, or semicolons.' }
$key = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::ClassesRoot, [Microsoft.Win32.RegistryView]::Registry64)
try {
    $cls = $key.OpenSubKey('CLSID\{67030926-1754-4FDA-9788-7F731CBDAE42}\InprocServer32')
    if (-not $cls) { throw 'Register the existing dynamic LiveCloudKd backend first.' }
    try { $backend = ([string]$cls.GetValue('')).Trim('"') } finally { $cls.Dispose() }
} finally { $key.Dispose() }
if (-not (Test-Path -LiteralPath $backend)) { throw "Backend missing: $backend" }
$expectedBackend = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'backend\ExdiKdSample.dll'))
if (-not [string]::Equals([IO.Path]::GetFullPath($backend), $expectedBackend, [StringComparison]::OrdinalIgnoreCase)) {
    throw "LiveCloudKd COM points to $backend. Run .\Register-SkBackend.ps1 from this directory, then retry."
}
$readMethod = & (Join-Path $PSScriptRoot 'Set-SkReadMethod.ps1')
Write-Output $readMethod
$vms = @(Hyper-V\Get-VM -Name $VmName -ErrorAction Stop)
if ($vms.Count -ne 1 -or $vms[0].Name -ne $VmName) { throw "VM name did not resolve to exactly one VM: $VmName" }
$vm = $vms[0]
if ($vm.State -ne 'Running') { throw "VM must be running: $VmName" }
$memory = Hyper-V\Get-VMMemory -VMName $VmName
$cpu = Hyper-V\Get-VMProcessor -VMName $VmName
if ($memory.DynamicMemoryEnabled) { throw 'Dynamic memory must be disabled for the selected VM.' }
if ($cpu.Count -ne 1) { throw 'This adapter supports exactly one virtual CPU.' }
if ($cpu.ExposeVirtualizationExtensions) {
    throw 'Nested virtualization is exposed to this VM. In this configuration the backend reported hvix64 instead of the guest kernel and could not read VTL1 registers. Shut down the VM, set ExposeVirtualizationExtensions to False, and confirm Guest VSM remains active before retrying.'
}
$resolver = Join-Path $PSScriptRoot 'artifacts\resolve-vm-index.exe'
$hvlib = Join-Path $PSScriptRoot 'backend\hvlib.dll'
if (-not (Test-Path -LiteralPath $resolver)) { throw "VM index resolver missing: $resolver. Run build.cmd." }
if (-not (Test-Path -LiteralPath $hvlib)) { throw "hvlib missing: $hvlib" }
$resolvedIndex = & $resolver $hvlib $vm.Name
if ($LASTEXITCODE -ne 0) { throw "Could not resolve the LiveCloudKd index for $VmName (exit code $LASTEXITCODE)." }
$index = [int]$resolvedIndex
if (-not $WinDbgPath) {
    $WinDbgPath = (Get-Command WinDbgX.exe -ErrorAction Stop).Source
}
if (-not (Test-Path -LiteralPath $WinDbgPath)) { throw "WinDbg executable missing: $WinDbgPath" }
if (-not $EngineDirectory) {
    $exeDirectory = Split-Path $WinDbgPath
    if (Test-Path -LiteralPath (Join-Path $exeDirectory 'dbgeng.dll')) {
        $EngineDirectory = $exeDirectory
    } elseif (Test-Path -LiteralPath (Join-Path $exeDirectory 'amd64\dbgeng.dll')) {
        $EngineDirectory = Join-Path $exeDirectory 'amd64'
    } else {
        try {
            $packages = @(Get-AppxPackage -Name Microsoft.WinDbg -ErrorAction Stop)
            if ($packages.Count -ne 1) { throw 'Ambiguous WinDbg package selection.' }
            $EngineDirectory = Join-Path $packages[0].InstallLocation 'amd64'
        } catch {
            throw 'Cannot locate the WinDbg engine. Pass -EngineDirectory with the amd64 directory shown in the EXDI log.'
        }
    }
}
if (-not (Test-Path -LiteralPath (Join-Path $EngineDirectory 'dbgeng.dll'))) { throw "dbgeng.dll missing from EngineDirectory: $EngineDirectory" }
$other = @(Microsoft.PowerShell.Management\Get-Process -ErrorAction SilentlyContinue | Microsoft.PowerShell.Core\Where-Object { $_.ProcessName -in @('windbg', 'windbgx', 'DbgX.Shell', 'EngHost', 'kd', 'LiveCloudKd', 'sk-broker') })
if ($other.Count) {
    $details = ($other | Microsoft.PowerShell.Core\ForEach-Object { '{0} (PID {1})' -f $_.ProcessName, $_.Id }) -join ', '
    $message = "Debugger processes detected: $details. Close their sessions normally before launching this transport. No process was terminated."
    if ($Launch) { throw $message }
    Write-Warning $message
}
if (-not [string]::Equals([IO.Path]::GetPathRoot($dll), [IO.Path]::GetPathRoot($EngineDirectory), [StringComparison]::OrdinalIgnoreCase)) {
    $runtimeRoot = if ([string]::Equals([IO.Path]::GetPathRoot($env:ProgramData), [IO.Path]::GetPathRoot($EngineDirectory), [StringComparison]::OrdinalIgnoreCase)) {
        $env:ProgramData
    } else {
        Join-Path ([IO.Path]::GetPathRoot($EngineDirectory)) 'ProgramData'
    }
    $runtimeDirectory = Join-Path $runtimeRoot 'SecureKernelDbgX\artifacts'
    if ($Launch) {
        [IO.Directory]::CreateDirectory($runtimeDirectory) | Out-Null
        foreach ($name in @('sk.dll', 'sk-broker.exe')) {
            Copy-Item -LiteralPath (Join-Path (Split-Path $dll) $name) -Destination (Join-Path $runtimeDirectory $name) -Force
        }
    }
    $dll = Join-Path $runtimeDirectory 'sk.dll'
    Write-Output "Adapter runtime directory: $runtimeDirectory"
}
$inproc = Get-SkInprocPath -EngineDirectory $EngineDirectory -DllPath $dll
$selector = 'Kd=Guess'
if ($NtBase) {
    if ($NtBase -notmatch '^0x[0-9a-fA-F]{16}$') { throw 'NtBase must be a current address formatted as 0x + 16 hex digits.' }
    $selector = "NtBaseAddr=$NtBase"
}
$connection = "exdi:CLSID={46547473-4371-45DE-94E4-65B0AEC45DF2},Inproc=$inproc,$selector,DataBreaks=Exdi"
Write-Output "VM: $VmName (LiveCloudKd index $index, resolved from the current partition list)"
Write-Output "Backend: $backend"
Write-Output "WinDbg: $WinDbgPath"
Write-Output "Engine directory: $EngineDirectory"
Write-Output "EXDI: $connection"
Write-Output "After connection, load the SAME DLL: .load `"$dll`""
Write-Output 'Then: !status, !vtl 1, !bind CURRENT_SECUREKERNEL_BASE (commands from the DLL just loaded)'
if (-not $Launch) { Write-Output 'Preflight only. Add -Launch to open the interactive debugger.'; return }
$brokerPath = Join-Path (Split-Path $dll) 'sk-broker.exe'
if (-not [IO.File]::Exists($brokerPath)) { throw 'Build sk-broker.exe with build.cmd first.' }
& (Join-Path $PSScriptRoot 'Set-SkBackendElevation.ps1') -DllPath $dll
if ($CaptureCrash) { & (Join-Path $PSScriptRoot 'Set-SkCrashCapture.ps1') }
$sessionId = [Guid]::NewGuid().ToString('N')
$sessionFile = Join-Path (Split-Path $dll) 'backend-session.txt'
$readyFile = Join-Path (Split-Path $dll) ('broker-' + $sessionId + '.ready')
$brokerLog = Join-Path (Split-Path $dll) ('broker-' + $sessionId + '.log')
$config = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\LiveCloudKd\Parameters', $true)
if (-not $config) { throw 'LiveCloudKd configuration is missing or is not writable.' }
try { $config.SetValue('VmId', $index, [Microsoft.Win32.RegistryValueKind]::DWord) } finally { $config.Dispose() }
[IO.File]::WriteAllText($sessionFile, $sessionId, [Text.Encoding]::ASCII)
Write-Output 'Starting elevated backend. Accept UAC if prompted, then click the Enigma banner.'
$brokerProcess = Start-Process -FilePath $brokerPath -Verb RunAs -WindowStyle Hidden -ArgumentList @('--serve', $sessionId) -PassThru
$deadline = [DateTime]::UtcNow.AddSeconds(120)
while (-not [IO.File]::Exists($readyFile)) {
    $brokerProcess.Refresh()
    if ($brokerProcess.HasExited) { throw "Backend exited before publishing its interface. Read $brokerLog" }
    if ([DateTime]::UtcNow -gt $deadline) {
        throw "Backend not ready within 120 seconds. Read $brokerLog. Close its dialogs, then run .\artifacts\sk-broker.exe --stop before retrying."
    }
    Microsoft.PowerShell.Utility\Start-Sleep -Milliseconds 250
}
Write-Output "Elevated backend ready (PID $($brokerProcess.Id)). Log: $brokerLog"
Write-Output "After closing WinDbg, stop the backend: `"$brokerPath`" --stop"
# WinDbg invokes DllRegisterServer for the adapter's private COM class on launch.
# Backend elevation metadata is configured above; UAC remains enabled.
Start-Process -FilePath $WinDbgPath -ArgumentList @('-v', '-kx', ('"' + $connection + '"')) -WorkingDirectory (Split-Path $dll)
