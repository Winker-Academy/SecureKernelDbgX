#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "broker-common.h"
#include "broker-publisher.h"
#include "artifacts/exdi3.h"
#include <cstdio>
using Microsoft::WRL::ComPtr;

static DWORD pump(HANDLE event) {
    for (;;) {
        const DWORD wait = MsgWaitForMultipleObjectsEx(1, &event, INFINITE, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        if (wait == WAIT_OBJECT_0 || wait == WAIT_FAILED) return wait;
        MSG message{};
        while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
            if (message.message == WM_QUIT) return WAIT_OBJECT_0;
            TranslateMessage(&message); DispatchMessageW(&message);
        }
    }
}
static int serve(const std::wstring& id, const std::wstring& dir) {
    HANDLE singleton = CreateMutexW(nullptr, FALSE, L"Local\\SkExdiBackend.Singleton");
    if (!singleton) return 10;
    if (GetLastError() == ERROR_ALREADY_EXISTS) { CloseHandle(singleton); return 11; }
    HANDLE stop = CreateEventW(nullptr, TRUE, FALSE, (L"Local\\SkExdiBackend.Stop." + id).c_str());
    if (!stop) { CloseHandle(singleton); return 12; }
    ComPtr<IeXdiServer3> server;
    BIND_OPTS3 options{}; options.cbStruct = sizeof(options); options.dwClassContext = CLSCTX_LOCAL_SERVER;
    puts("Activating elevated LiveCloudKd backend..."); fflush(stdout);
    HRESULT hr = CoGetObject(L"Elevation:Administrator!new:{67030926-1754-4FDA-9788-7F731CBDAE42}",
        &options, IID_PPV_ARGS(&server));
    printf("Activation HRESULT=0x%08lX\n", static_cast<unsigned long>(hr)); fflush(stdout);
    ComPtr<IRunningObjectTable> table; ComPtr<IMoniker> name; DWORD cookie{};
    ComPtr<IClassFactory> publisher;
    if (SUCCEEDED(hr)) hr = GetRunningObjectTable(0, &table);
    if (SUCCEEDED(hr)) hr = skbroker::moniker(id, &name);
    if (SUCCEEDED(hr)) {
        publisher.Attach(new skbroker::Publisher(server.Get()));
        hr = table->Register(ROTFLAGS_REGISTRATIONKEEPSALIVE, publisher.Get(), name.Get(), &cookie);
        printf("ROT.Register local publisher HRESULT=0x%08lX\n", static_cast<unsigned long>(hr)); fflush(stdout);
        if (hr == MK_S_MONIKERALREADYREGISTERED) { table->Revoke(cookie); cookie = 0; hr = E_UNEXPECTED; }
    }
    const auto ready = dir + L"broker-" + id + L".ready";
    if (SUCCEEDED(hr)) {
        std::ofstream file(ready, std::ios::binary); file << GetCurrentProcessId(); file.close();
        if (!file) hr = E_FAIL;
    }
    printf("Publish HRESULT=0x%08lX\n", static_cast<unsigned long>(hr)); fflush(stdout);
    if (SUCCEEDED(hr)) pump(stop);
    DeleteFileW(ready.c_str());
    if (cookie) table->Revoke(cookie);
    publisher.Reset(); server.Reset(); CloseHandle(stop); CloseHandle(singleton);
    return FAILED(hr) ? 13 : 0;
}
int wmain(int argc, wchar_t** argv) {
    const auto dir = skbroker::directory(nullptr);
    if (dir.empty() || argc < 2) return 2;
    if (argc == 2 && !wcscmp(argv[1], L"--stop")) {
        const auto id = skbroker::session(dir); if (id.empty()) return 3;
        HANDLE event = OpenEventW(EVENT_MODIFY_STATE, FALSE, (L"Local\\SkExdiBackend.Stop." + id).c_str());
        if (!event) { printf("Cannot open broker stop event: %lu\n", GetLastError()); return 4; }
        const BOOL ok = SetEvent(event); CloseHandle(event); return ok ? 0 : 5;
    }
    if (argc != 3 || wcscmp(argv[1], L"--serve") || !skbroker::valid(argv[2])) return 2;
    if (!skbroker::elevated()) { puts("Refusing backend activation without administrator elevation."); return 6; }
    FILE* log{};
    if (_wfreopen_s(&log, (dir + L"broker-" + argv[2] + L".log").c_str(), L"w", stdout)) return 7;
    printf("Broker PID=%lu elevated=1\n", GetCurrentProcessId()); fflush(stdout);
    const HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    if (FAILED(hr)) return 8;
    int result = 9;
    try { result = serve(argv[2], dir); } catch (...) { puts("Broker exception."); }
    CoUninitialize(); return result;
}
