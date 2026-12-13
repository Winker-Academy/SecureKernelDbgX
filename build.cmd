@echo off
setlocal
if not defined VSCMD_ARG_TGT_ARCH (
  if defined SK_VCVARS (
    call "%SK_VCVARS%"
  ) else (
    echo Run from an x64 Native Tools Command Prompt, or set SK_VCVARS to vcvars64.bat.
    exit /b 1
  )
)
if /i not "%VSCMD_ARG_TGT_ARCH%"=="x64" exit /b 1
if not defined SK_DEBUGGER_INC set "SK_DEBUGGER_INC=%ProgramFiles(x86)%\Windows Kits\10\Debuggers\inc"
pushd "%~dp0"
if not exist artifacts mkdir artifacts
midl /nologo /env x64 /out artifacts /h exdi3.h /iid exdi3_i.c "%ProgramFiles(x86)%\Windows Kits\10\Debuggers\x64\sdk\samples\exdi\ExdiKdSample\ExdiKdSample\exdi3.idl"
if errorlevel 1 goto failed
rc /nologo /fo artifacts\sk.res sk.rc
if errorlevel 1 goto failed
cl /nologo /std:c++20 /EHsc /W4 /WX /MT /LD /I"%SK_DEBUGGER_INC%" extension.cpp transport.cpp artifacts\sk.res /Foartifacts\ /Feartifacts\sk.dll /link /DEF:sk.def /INCREMENTAL:NO /DYNAMICBASE /NXCOMPAT advapi32.lib ole32.lib oleaut32.lib
if errorlevel 1 goto failed
cl /nologo /std:c++20 /EHsc /W4 /WX /MT broker.cpp /Foartifacts\broker.obj /Feartifacts\sk-broker.exe /link /INCREMENTAL:NO advapi32.lib ole32.lib user32.lib
if errorlevel 1 goto failed
cl /nologo /std:c++20 /EHsc /W4 /WX /MT resolve-vm-index.cpp /Foartifacts\resolve-vm-index.obj /Feartifacts\resolve-vm-index.exe /link /INCREMENTAL:NO
if errorlevel 1 goto failed
popd
exit /b 0
:failed
popd
exit /b 1
