#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <wrl/client.h>
#include <atomic>
#include <string>
#include <cstdio>
#include <algorithm>
#include <vector>
#include "artifacts/exdi3.h"
#include "transport.h"
#include "broker-common.h"
using Microsoft::WRL::ComPtr;
namespace {
void trace(const char* name, const char* phase, HRESULT hr = S_OK) noexcept {
    const DWORD savedError = GetLastError();
    static std::atomic<unsigned> lines{0};
    const bool runControl = strcmp(name, "Run") == 0 || strcmp(name, "Halt") == 0 ||
        strcmp(name, "GetRunStatus") == 0 || strcmp(name, "ReadVirtualMemory.physicalFallback") == 0;
    const bool breakpointOperation = strstr(name, "Breakpoint") != nullptr ||
        strstr(name, "BpAvail") != nullptr || strcmp(name, "SetContext") == 0;
    if (++lines <= 10000 || runControl || breakpointOperation) {
        wchar_t temp[32768]{};
        HMODULE module{};
        DWORD n = 0;
        if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(&lines), &module)) {
            n = GetModuleFileNameW(module, temp, ARRAYSIZE(temp));
            if (n && n < ARRAYSIZE(temp) - 64) {
                auto slash = wcsrchr(temp, L'\\');
                if (slash) {
                    slash[1] = 0; wcscat_s(temp, L"logs"); CreateDirectoryW(temp, nullptr);
                    wcscat_s(temp, L"\\"); n = static_cast<DWORD>(wcslen(temp));
                } else n = 0;
            }
        }
        if (n && n < ARRAYSIZE(temp) - 64) {
            wchar_t path[32768]{};
            swprintf_s(path, L"%sSkExdi-%lu.log", temp, GetCurrentProcessId());
            HANDLE file = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
            if (file != INVALID_HANDLE_VALUE) {
                char line[256];
                int len = sprintf_s(line, "%llu thread=%lu %s %s hr=0x%08lX\r\n",
                    GetTickCount64(), GetCurrentThreadId(), name, phase, static_cast<unsigned long>(hr));
                DWORD done{};
                if (len > 0) WriteFile(file, line, static_cast<DWORD>(len), &done, nullptr);
                CloseHandle(file);
            }
        }
    }
    SetLastError(savedError);
}
template<class F> HRESULT traced(const char* name, F call) {
    trace(name, "ENTER"); HRESULT hr = call(); trace(name, "RETURN", hr); return hr;
}
// Log the effective activation context, not just EngHost's primary token.
// No token is changed and no identity/credential data is written to the log.
void traceActivationContext() noexcept {
    auto inspect = [](HANDLE token, const char* prefix) {
        TOKEN_ELEVATION elevation{}; TOKEN_ELEVATION_TYPE type{}; DWORD size{};
        char name[96]{};
        sprintf_s(name, "%s.elevated", prefix);
        if (GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size))
            trace(name, "VALUE", static_cast<HRESULT>(elevation.TokenIsElevated));
        else trace(name, "ERROR", HRESULT_FROM_WIN32(GetLastError()));
        sprintf_s(name, "%s.elevationType", prefix);
        if (GetTokenInformation(token, TokenElevationType, &type, sizeof(type), &size))
            trace(name, "VALUE", static_cast<HRESULT>(type));
        else trace(name, "ERROR", HRESULT_FROM_WIN32(GetLastError()));
    };
    HANDLE token{};
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        inspect(token, "activation.process"); CloseHandle(token);
    } else trace("activation.process", "ERROR", HRESULT_FROM_WIN32(GetLastError()));
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
        inspect(token, "activation.thread");
        SECURITY_IMPERSONATION_LEVEL level{}; DWORD size{};
        if (GetTokenInformation(token, TokenImpersonationLevel, &level, sizeof(level), &size))
            trace("activation.thread.impersonationLevel", "VALUE", static_cast<HRESULT>(level));
        else trace("activation.thread.impersonationLevel", "ERROR", HRESULT_FROM_WIN32(GetLastError()));
        CloseHandle(token);
    } else {
        const DWORD error = GetLastError();
        trace("activation.thread", error == ERROR_NO_TOKEN ? "NO_TOKEN" : "ERROR", HRESULT_FROM_WIN32(error));
    }
    APTTYPE apartment{}; APTTYPEQUALIFIER qualifier{};
    const HRESULT hr = CoGetApartmentType(&apartment, &qualifier);
    if (SUCCEEDED(hr)) {
        trace("activation.apartment", "VALUE", static_cast<HRESULT>(apartment));
        trace("activation.apartmentQualifier", "VALUE", static_cast<HRESULT>(qualifier));
    } else trace("activation.apartment", "ERROR", hr);
}
// Private class ID registered by WinDbg's Inproc loader.
const CLSID classId = {0x46547473,0x4371,0x45de,{0x94,0xe4,0x65,0xb0,0xae,0xc4,0x5d,0xf2}};
const CLSID backendId = {0x67030926,0x1754,0x4fda,{0x97,0x88,0x7f,0x73,0x1c,0xbd,0xae,0x42}};
std::atomic<uint64_t> epoch{0};
std::atomic<int> active{0}, vtl{-1};
class Transport;
Transport* current = nullptr; // STA: used only by the debugger engine command thread.
HRESULT backend(ComPtr<IeXdiServer3>& server) {
    // Only the standalone elevated broker activates the third-party server.
    // EngHost retrieves an existing COM proxy; no in-engine activation fallback.
    traceActivationContext();
    HMODULE module{};
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        reinterpret_cast<LPCWSTR>(&epoch), &module)) return HRESULT_FROM_WIN32(GetLastError());
    const auto id = skbroker::session(skbroker::directory(module));
    if (id.empty()) return HRESULT_FROM_WIN32(ERROR_NOT_READY);
    if (!skbroker::elevated()) return E_ACCESSDENIED;
    ComPtr<IUnknown> object;
    HRESULT hr = traced("backend.ROT.GetObject", [&] { return skbroker::lookup(id, &object); });
    if (FAILED(hr)) return hr;
    ComPtr<IClassFactory> publisher;
    hr = traced("backend.ROT.QI.Publisher", [&] { return object.As(&publisher); });
    if (FAILED(hr)) return hr;
    return traced("backend.Publisher.GetEXDI", [&] { return publisher->CreateInstance(nullptr, IID_PPV_ARGS(&server)); });
}
bool copyByteArray(SAFEARRAY* array, BYTE* output, DWORD expected) {
    if (!array || SafeArrayGetDim(array) != 1 || SafeArrayGetElemsize(array) != 1) return false;
    LONG lower{}, upper{};
    if (FAILED(SafeArrayGetLBound(array, 1, &lower)) ||
        FAILED(SafeArrayGetUBound(array, 1, &upper)) ||
        static_cast<ULONGLONG>(static_cast<LONGLONG>(upper) - lower + 1) != expected) return false;
    BYTE* data{};
    if (FAILED(SafeArrayAccessData(array, reinterpret_cast<void**>(&data)))) return false;
    if (expected) memcpy(output, data, expected);
    SafeArrayUnaccessData(array);
    return true;
}
bool readPhysical(IeXdiServer3* server, ULONGLONG gpa, BYTE* output, DWORD count) {
    SAFEARRAY* array{};
    const HRESULT hr = server->ReadPhysicalMemoryOrPeriphIO(gpa, astPhysicalMemory, count, &array);
    const bool ok = SUCCEEDED(hr) && copyByteArray(array, output, count);
    if (array) SafeArrayDestroy(array);
    return ok;
}
bool translate(IeXdiServer3* server, ULONGLONG va, ULONGLONG cr3,
               ULONGLONG cr4, ULONGLONG& gpa) {
    constexpr ULONGLONG physicalMask = 0x000FFFFFFFFFF000ULL;
    ULONGLONG table = cr3 & physicalMask;
    const int top = (cr4 & (1ULL << 12)) ? 5 : 4;
    for (int level = top; level >= 1; --level) {
        const unsigned shift = 12 + 9 * (level - 1);
        const ULONGLONG index = (va >> shift) & 0x1FF;
        ULONGLONG entry{};
        if (!readPhysical(server, table + index * sizeof(entry),
                          reinterpret_cast<BYTE*>(&entry), sizeof(entry)) || !(entry & 1)) return false;
        const bool large = (level == 3 || level == 2) && (entry & (1ULL << 7));
        if (level == 1 || large) {
            const ULONGLONG offsetMask = (1ULL << shift) - 1;
            gpa = (entry & physicalMask & ~offsetMask) | (va & offsetMask);
            return true;
        }
        table = entry & physicalMask;
    }
    return false;
}
bool readTranslated(IeXdiServer3* server, IeXdiX86_64Context3* context,
                    ULONGLONG address, DWORD count, std::vector<BYTE>& output) {
    if (!context || !count || count > 0x10000 || address + count - 1 < address) return false;
    CONTEXT_X86_64 registers{};
    registers.RegGroupSelection.fControlRegs = TRUE;
    registers.RegGroupSelection.fIntegerRegs = TRUE;
    registers.RegGroupSelection.fSystemRegisters = TRUE;
    if (FAILED(context->GetContext(0, &registers)) || !registers.RegCr3) return false;
    output.resize(count);
    for (DWORD offset = 0; offset < count;) {
        const ULONGLONG va = address + offset;
        ULONGLONG gpa{};
        if (!translate(server, va, registers.RegCr3, registers.RegCr4, gpa)) return false;
        const DWORD chunk = std::min<DWORD>(count - offset, 0x1000 - static_cast<DWORD>(va & 0xFFF));
        if (!readPhysical(server, gpa, output.data() + offset, chunk)) return false;
        offset += chunk;
    }
    return true;
}
class Transport final : public IeXdiServer3, public IeXdiX86_64Context3 {
    std::atomic<ULONG> refs{1};
    ComPtr<IeXdiServer3> inner;
    ComPtr<IeXdiX86_64Context3> context;
public:
    explicit Transport(ComPtr<IeXdiServer3> server) : inner(server) {
        traced("backend.QI.AMD64Context", [&] { return inner.As(&context); }); ++epoch; ++active; current = this; vtl = -1;
    }
    ~Transport() { current = nullptr; --active; ++epoch; vtl = -1; }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** out) override {
        if (!out) return E_POINTER; *out = nullptr;
        if (iid == __uuidof(IUnknown) || iid == __uuidof(IeXdiServer3)) *out = static_cast<IeXdiServer3*>(this);
        else if (iid == __uuidof(IeXdiX86_64Context3) && context) *out = static_cast<IeXdiX86_64Context3*>(this);
        else return E_NOINTERFACE;
        AddRef(); return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs; }
    ULONG STDMETHODCALLTYPE Release() override { auto n = --refs; if (!n) delete this; return n; }
    HRESULT STDMETHODCALLTYPE GetContext(DWORD cpu, PCONTEXT_X86_64 c) override { return traced("GetContext", [&] { return context ? context->GetContext(cpu, c) : E_NOINTERFACE; }); }
    HRESULT STDMETHODCALLTYPE SetContext(DWORD cpu, CONTEXT_X86_64 c) override { return traced("SetContext", [&] { return context ? context->SetContext(cpu, c) : E_NOINTERFACE; }); }
    HRESULT STDMETHODCALLTYPE GetTargetInfo(PGLOBAL_TARGET_INFO_STRUCT p) override { return traced("GetTargetInfo", [&] { return inner->GetTargetInfo(p); }); }
    HRESULT STDMETHODCALLTYPE GetRunStatus(PRUN_STATUS_TYPE state, PHALT_REASON_TYPE reason, ADDRESS_TYPE* address,
        DWORD* exception, DWORD* cpu) override {
        trace("GetRunStatus", "ENTER");
        const HRESULT hr = inner->GetRunStatus(state, reason, address, exception, cpu);
        char result[96] = "RETURN";
        if (hr == S_OK && state && reason && cpu) {
            sprintf_s(result, "RETURN state=%u reason=%u cpu=%lu",
                static_cast<unsigned>(*state), static_cast<unsigned>(*reason), *cpu);
        }
        trace("GetRunStatus", result, hr);
        return hr;
    }
    HRESULT STDMETHODCALLTYPE Run() override { return traced("Run", [&] { return inner->Run(); }); }
    HRESULT STDMETHODCALLTYPE Halt() override { return traced("Halt", [&] { return inner->Halt(); }); }
    HRESULT STDMETHODCALLTYPE DoSingleStep(DWORD cpu) override { return inner->DoSingleStep(cpu); }
    HRESULT STDMETHODCALLTYPE Reboot() override { vtl = -1; ++epoch; return inner->Reboot(); }
    HRESULT STDMETHODCALLTYPE GetNbCodeBpAvail(DWORD* h, DWORD* s) override { return traced("GetNbCodeBpAvail", [&] { return inner->GetNbCodeBpAvail(h,s); }); }
    HRESULT STDMETHODCALLTYPE GetNbDataBpAvail(DWORD* p) override { return traced("GetNbDataBpAvail", [&] { return inner->GetNbDataBpAvail(p); }); }
    HRESULT STDMETHODCALLTYPE AddCodeBreakpoint(ADDRESS_TYPE a, CBP_KIND k, MEM_TYPE m, DWORD mode, DWORD bypass, IeXdiCodeBreakpoint3** p) override { return traced("AddCodeBreakpoint", [&] { return inner->AddCodeBreakpoint(a,k,m,mode,bypass,p); }); }
    HRESULT STDMETHODCALLTYPE DelCodeBreakpoint(IeXdiCodeBreakpoint3* p) override { return inner->DelCodeBreakpoint(p); }
    HRESULT STDMETHODCALLTYPE AddDataBreakpoint(ADDRESS_TYPE a, ADDRESS_TYPE mask, DWORD d, DWORD dm, BYTE w, MEM_TYPE mt, BYTE as, DATA_ACCESS_TYPE access, DWORD bypass, IeXdiDataBreakpoint3** p) override { return traced("AddDataBreakpoint", [&] { return inner->AddDataBreakpoint(a,mask,d,dm,w,mt,as,access,bypass,p); }); }
    HRESULT STDMETHODCALLTYPE DelDataBreakpoint(IeXdiDataBreakpoint3* p) override { return inner->DelDataBreakpoint(p); }
    HRESULT STDMETHODCALLTYPE StartNotifyingRunChg(IeXdiClientNotifyRunChg3* p, DWORD* cookie) override { return traced("StartNotifyingRunChg", [&] { return inner->StartNotifyingRunChg(p,cookie); }); }
    HRESULT STDMETHODCALLTYPE StopNotifyingRunChg(DWORD c) override { return inner->StopNotifyingRunChg(c); }
    HRESULT STDMETHODCALLTYPE ReadVirtualMemory(ADDRESS_TYPE a, DWORD n, SAFEARRAY** b) override {
        return traced("ReadVirtualMemory", [&] {
            if (!b) return E_POINTER;
            const HRESULT hr = inner->ReadVirtualMemory(a, n, b);
            if (FAILED(hr) || !*b || !n || n > 0x10000) return hr;
            std::vector<BYTE> original(n);
            if (!copyByteArray(*b, original.data(), n) ||
                std::any_of(original.begin(), original.end(), [](BYTE value) { return value != 0; })) return hr;
            std::vector<BYTE> translated;
            if (!readTranslated(inner.Get(), context.Get(), a, n, translated) ||
                std::none_of(translated.begin(), translated.end(), [](BYTE value) { return value != 0; })) return hr;
            SAFEARRAY* replacement = SafeArrayCreateVector(VT_UI1, 0, n);
            if (!replacement) return hr;
            memcpy(replacement->pvData, translated.data(), n);
            SafeArrayDestroy(*b);
            *b = replacement;
            char detail[96]{};
            sprintf_s(detail, "APPLIED va=%016llX bytes=%lu", a, n);
            trace("ReadVirtualMemory.physicalFallback", detail);
            return S_OK;
        });
    }
    HRESULT STDMETHODCALLTYPE WriteVirtualMemory(ADDRESS_TYPE a, SAFEARRAY* b, DWORD* n) override { return inner->WriteVirtualMemory(a,b,n); }
    HRESULT STDMETHODCALLTYPE ReadPhysicalMemoryOrPeriphIO(ADDRESS_TYPE a, ADDRESS_SPACE_TYPE s, DWORD n, SAFEARRAY** b) override { return traced("ReadPhysicalMemory", [&] { return inner->ReadPhysicalMemoryOrPeriphIO(a,s,n,b); }); }
    HRESULT STDMETHODCALLTYPE WritePhysicalMemoryOrPeriphIO(ADDRESS_TYPE a, ADDRESS_SPACE_TYPE s, SAFEARRAY* b, DWORD* n) override { return inner->WritePhysicalMemoryOrPeriphIO(a,s,b,n); }
    HRESULT STDMETHODCALLTYPE Ioctl(SAFEARRAY* in, DWORD n, SAFEARRAY** out) override { return inner->Ioctl(in,n,out); }
    HRESULT STDMETHODCALLTYPE GetNumberOfProcessors(DWORD* p) override { return traced("GetNumberOfProcessors", [&] { return inner->GetNumberOfProcessors(p); }); }
    HRESULT STDMETHODCALLTYPE GetLastHitBreakpoint(DBGENG_EXDI3_GET_BREAKPOINT_HIT_OUT* p) override { return inner->GetLastHitBreakpoint(p); }
    HRESULT STDMETHODCALLTYPE GetKPCRForProcessor(DWORD cpu, ULONG64* p) override { return inner->GetKPCRForProcessor(cpu,p); }
    HRESULT STDMETHODCALLTYPE ReadKdVersionBlock(DWORD n, SAFEARRAY** p) override { return traced("ReadKdVersionBlock", [&] { return inner->ReadKdVersionBlock(n,p); }); }
    HRESULT STDMETHODCALLTYPE SetKeepaliveInterface(IeXdiKeepaliveInterface3* p) override { return traced("SetKeepaliveInterface", [&] { return inner->SetKeepaliveInterface(p); }); }
    HRESULT STDMETHODCALLTYPE ReadMSR(DWORD cpu, DWORD index, ULONG64* p) override {
        // 0x1111 is a backend command, not a physical MSR. Never probe it.
        if (index == 0x1111) return E_NOTIMPL;
        return inner->ReadMSR(cpu,index,p);
    }
    HRESULT STDMETHODCALLTYPE WriteMSR(DWORD cpu, DWORD index, ULONG64 value) override {
        if (index == 0x1111) {
            if (cpu != 0 || value > 1) return E_INVALIDARG;
            HRESULT hr = inner->WriteMSR(cpu,index,value); vtl = SUCCEEDED(hr) ? static_cast<int>(value) : -1; return hr;
        }
        return inner->WriteMSR(cpu,index,value);
    }
};
class Factory final : public IClassFactory {
    std::atomic<ULONG> refs{1};
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** out) override {
        if (!out) return E_POINTER; *out = nullptr;
        if (iid != __uuidof(IUnknown) && iid != __uuidof(IClassFactory)) return E_NOINTERFACE;
        *out = static_cast<IClassFactory*>(this); AddRef(); return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs; }
    ULONG STDMETHODCALLTYPE Release() override { auto n = --refs; if (!n) delete this; return n; }
    HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* outer, REFIID iid, void** out) override {
        if (!out) return E_POINTER; *out = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION;
        if (active != 0) return HRESULT_FROM_WIN32(ERROR_BUSY);
        try {
            ComPtr<IeXdiServer3> server; auto hr = backend(server); if (FAILED(hr)) return hr;
            hr = traced("Attach.Halt", [&] { return server->Halt(); });
            if (FAILED(hr)) return hr;
            auto t = new Transport(server); hr = t->QueryInterface(iid, out); t->Release(); return hr;
        } catch (...) { return E_FAIL; }
    }
    HRESULT STDMETHODCALLTYPE LockServer(BOOL) override { return S_OK; }
};
}
bool SkTransportActive() { return active == 1 && current; }
uint64_t SkTransportEpoch() { return epoch; }
int SkTransportVtl() { return vtl; }
HRESULT SkSelectVtl(unsigned value) { return SkTransportActive() ? current->WriteMSR(0, 0x1111, value) : E_UNEXPECTED; }
STDAPI DllGetClassObject(REFCLSID cls, REFIID iid, void** out) {
    trace("adapter.DllGetClassObject", "ENTER");
    if (!out) return E_POINTER; *out = nullptr;
    if (cls != classId) return CLASS_E_CLASSNOTAVAILABLE;
    try { auto f = new Factory(); auto hr = f->QueryInterface(iid, out); f->Release(); return hr; }
    catch (...) { return E_OUTOFMEMORY; }
}
STDAPI DllCanUnloadNow() { return S_FALSE; }

namespace {
const wchar_t* registrationKey = L"Software\\Classes\\CLSID\\{46547473-4371-45DE-94E4-65B0AEC45DF2}\\InprocServer32";
HRESULT ownModulePath(std::wstring& path) {
    static const int anchor = 0;
    HMODULE module{};
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        reinterpret_cast<LPCWSTR>(&anchor), &module)) return HRESULT_FROM_WIN32(GetLastError());
    wchar_t buffer[32768]{};
    DWORD n = GetModuleFileNameW(module, buffer, ARRAYSIZE(buffer));
    if (!n) return HRESULT_FROM_WIN32(GetLastError());
    if (n == ARRAYSIZE(buffer)) return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
    path.assign(buffer, n); return S_OK;
}
}
// WinDbg's Inproc loader invokes registration before COM activation. Register
// only our private x64 class; never touch the existing LiveCloudKd class/driver.
STDAPI DllRegisterServer() {
    trace("adapter.DllRegisterServer", "ENTER");
    try {
        std::wstring path; auto hr = ownModulePath(path); if (FAILED(hr)) return hr;
        HKEY key{};
        auto rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, registrationKey, 0, nullptr, 0,
            KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &key, nullptr);
        if (rc != ERROR_SUCCESS) return HRESULT_FROM_WIN32(rc);
        rc = RegSetValueExW(key, nullptr, 0, REG_SZ, reinterpret_cast<const BYTE*>(path.c_str()),
            static_cast<DWORD>((path.size() + 1) * sizeof(wchar_t)));
        if (rc == ERROR_SUCCESS) {
            const wchar_t model[] = L"Apartment";
            rc = RegSetValueExW(key, L"ThreadingModel", 0, REG_SZ, reinterpret_cast<const BYTE*>(model), sizeof(model));
        }
        RegCloseKey(key); return HRESULT_FROM_WIN32(rc);
    } catch (...) { return E_FAIL; }
}
STDAPI DllUnregisterServer() {
    try {
        std::wstring path; auto hr = ownModulePath(path); if (FAILED(hr)) return hr;
        wchar_t registered[32768]{}; DWORD n = sizeof(registered);
        auto rc = RegGetValueW(HKEY_LOCAL_MACHINE, registrationKey, nullptr,
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, nullptr, registered, &n);
        if (rc == ERROR_FILE_NOT_FOUND) return S_OK;
        if (rc != ERROR_SUCCESS) return HRESULT_FROM_WIN32(rc);
        // Do not unregister a newer copy of the adapter from an older DLL.
        if (_wcsicmp(registered, path.c_str())) return HRESULT_FROM_WIN32(ERROR_REVISION_MISMATCH);
        rc = RegDeleteKeyExW(HKEY_LOCAL_MACHINE, registrationKey, KEY_WOW64_64KEY, 0);
        if (rc != ERROR_SUCCESS) return HRESULT_FROM_WIN32(rc);
        rc = RegDeleteKeyExW(HKEY_LOCAL_MACHINE,
            L"Software\\Classes\\CLSID\\{46547473-4371-45DE-94E4-65B0AEC45DF2}", KEY_WOW64_64KEY, 0);
        return HRESULT_FROM_WIN32(rc);
    } catch (...) { return E_FAIL; }
}
