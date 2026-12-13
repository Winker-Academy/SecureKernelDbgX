#pragma once
#include <windows.h>
#include <objbase.h>
#include <wrl/client.h>
#include <string>
#include <fstream>

namespace skbroker {
inline bool valid(const std::wstring& id) {
    if (id.size() != 32) return false;
    for (wchar_t c : id) if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f'))) return false;
    return true;
}
inline std::wstring directory(HMODULE module) {
    wchar_t path[32768]{};
    const DWORD n = GetModuleFileNameW(module, path, ARRAYSIZE(path));
    if (!n || n >= ARRAYSIZE(path)) return {};
    std::wstring result(path);
    const auto slash = result.find_last_of(L"\\/");
    return slash == std::wstring::npos ? L"" : result.substr(0, slash + 1);
}
inline HRESULT moniker(const std::wstring& id, IMoniker** out) {
    if (!valid(id)) return E_INVALIDARG;
    return CreateItemMoniker(L"!", (L"SkExdiBackend." + id).c_str(), out);
}
inline HRESULT lookup(const std::wstring& id, IUnknown** out) {
    if (!out) return E_POINTER;
    *out = nullptr;
    Microsoft::WRL::ComPtr<IMoniker> name;
    HRESULT hr = moniker(id, &name); if (FAILED(hr)) return hr;
    Microsoft::WRL::ComPtr<IRunningObjectTable> table;
    hr = GetRunningObjectTable(0, &table); if (FAILED(hr)) return hr;
    return table->GetObject(name.Get(), out);
}
inline std::wstring session(const std::wstring& dir) {
    std::ifstream input(dir + L"backend-session.txt", std::ios::binary);
    char buffer[33]{};
    input.read(buffer, sizeof(buffer));
    if (input.gcount() != 32) return {};
    std::wstring id; for (unsigned i = 0; i < 32; ++i) id += static_cast<wchar_t>(buffer[i]);
    return valid(id) ? id : L"";
}
inline bool elevated() {
    HANDLE token{}; if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION info{}; DWORD size{};
    const BOOL ok = GetTokenInformation(token, TokenElevation, &info, sizeof(info), &size);
    CloseHandle(token); return ok && info.TokenIsElevated;
}
}
