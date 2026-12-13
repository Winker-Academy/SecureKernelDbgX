# SecureKernelDbgX

SecureKernelDbgX launches modern WinDbg through an elevated LiveCloudKd EXDI backend for Hyper-V guest research. The launcher checks the selected VM, starts the broker, and opens an interactive WinDbg session. Runtime logs include run and breakpoint activity.

## Requirements

- Windows x64 Hyper-V host and a running, unshielded research VM.
- A running target VM with one virtual CPU, static memory, and virtualization extensions hidden from the guest.
- An administrator PowerShell console and installed WinDbg. Install WinDbg with `winget install --id Microsoft.WinDbg --exact` if needed.
- The bundled LiveCloudKd driver must be accepted by the host's code integrity policy. Host security policy changes are outside this repository.

## First use

Run from this directory in an administrator PowerShell console.

```powershell
.\Register-SkBackend.ps1
.\Start-SkDebugger.ps1 -VmName "YourVMName" -Launch
```

If registration reports that the `hvmm` service is absent, run `backend\LiveCloudKd.exe` once to initialize its driver, close it, then repeat registration. An Enigma banner may appear during registration or startup. The launcher resolves `-VmName` against the current LiveCloudKd partition list and sets the matching VM index before launching the backend. Its preflight prints the selected index, backend, WinDbg executable, and EXDI command. Add `-CaptureCrash` to collect WinDbg engine minidumps during diagnosis.

After closing WinDbg, stop the broker using the command printed by the launcher. The `-NtBase` option accepts a current NT kernel base when automatic discovery fails. The extension DLL can be loaded in WinDbg using the `.load` command printed by the launcher.

When the repository is on a different drive from the WinDbg engine, the launcher copies `sk.dll` and `sk-broker.exe` to `ProgramData\SecureKernelDbgX\artifacts` on the engine drive. Use the `.load` and broker stop paths printed for that session. Runtime logs are written beside the staged adapter.

## Build and files

`artifacts\sk.dll`, `artifacts\sk-broker.exe`, and `artifacts\resolve-vm-index.exe` are the bundled adapter, broker, and VM index resolver. Their source and `build.cmd` are included. Rebuild from an x64 Visual Studio Native Tools Command Prompt with the C++ toolchain, Windows SDK, and x64 Debugging Tools installed. The EXDI IDL is taken from the debugger SDK samples by `build.cmd`.

`backend\` contains the unmodified LiveCloudKd v1.0.20251103 dynamic EXDI release components.

`Set-SkReadMethod.ps1`, `Set-SkBackendElevation.ps1`, and `Set-SkCrashCapture.ps1` manage host settings used by the launcher. Each saves its prior settings in `artifacts\` when changed. Keep this directory locally until those settings are restored. Runtime files and logs in `artifacts\` are excluded from Git.

## Known limitations

Resuming execution after a Secure Kernel breakpoint may cause guest crashes. In one reported case, the Hyper-V host froze and required a restart. The cause remains unknown.

## Third-Party Notices

**Hyper-V Memory Manager** (`hvlib.dll` and `hvmm.sys`) © 2020 [Arthur Khudyaev](https://github.com/gerhart01). These files are distributed unchanged from [LiveCloudKd v1.0.20251103](https://github.com/gerhart01/LiveCloudKd/releases/tag/v1.0.20251103) under [CC BY-NC-ND 4.0](https://creativecommons.org/licenses/by-nc-nd/4.0/legalcode.en). See [Section 5 for the disclaimer of warranties and limitation of liability](https://creativecommons.org/licenses/by-nc-nd/4.0/legalcode.en#s5).

The [author’s original notice](https://github.com/gerhart01/LiveCloudKd/blob/7c03f6003477c51f2cf360d13f99815ea87b714d/ExdiKdSample/LICENSE.txt) includes this additional commercial use provision.

> Addition to that license (under conditions, that do not contradict with original license text) you can use that library in commercial purposes only with identification of the creator(s) of the Licensed  Material and any others designated to receive  attribution, in any reasonable manner requested by the Licensor (including by pseudonym if designated), in place, that can be indexed by searches engines.
