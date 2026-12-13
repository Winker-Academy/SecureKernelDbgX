#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cwchar>
#include <cstdio>
#include <cstddef>

struct VmConfig {
    int readMethod;
    int writeMethod;
    int suspendMethod;
    unsigned long long logLevel;
    BYTE forceFreezeCpu;
    BYTE pausePartition;
    HANDLE exdiConsoleHandle;
    BYTE reloadDriver;
    BYTE pfInjection;
    BYTE nestedScan;
    BYTE useDebugApiStopProcess;
    BYTE simpleMemory;
    BYTE replaceDecypheredKdbg;
    BYTE fullCrashDumpEmulation;
    BYTE enumGuestOsBuild;
};
static_assert(sizeof(VmConfig) == 48);
static_assert(offsetof(VmConfig, exdiConsoleHandle) == 32);

using GetDefaultConfig = BOOLEAN (*)(VmConfig*);
using EnumPartitions = unsigned long long* (*)(unsigned long long*, VmConfig*);
using GetData = BOOLEAN (*)(unsigned long long, int, void*);
using ClosePartition = void (*)(unsigned long long);

template <typename T> T getExport(HMODULE module, const char* name) {
    return reinterpret_cast<T>(GetProcAddress(module, name));
}

int wmain(int argc, wchar_t** argv) {
    if (argc != 3 || !argv[2][0]) {
        std::fputs("Usage: resolve-vm-index.exe FULL_PATH_TO_hvlib.dll VM_NAME\n", stderr);
        return 2;
    }
    HMODULE library = LoadLibraryExW(argv[1], nullptr,
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
    if (!library) {
        std::fprintf(stderr, "Cannot load hvlib.dll (Win32 %lu)\n", GetLastError());
        return 3;
    }
    auto defaults = getExport<GetDefaultConfig>(library, "SdkGetDefaultConfig");
    auto enumerate = getExport<EnumPartitions>(library, "SdkEnumPartitions");
    auto getData = getExport<GetData>(library, "SdkGetData");
    auto closePartition = getExport<ClosePartition>(library, "SdkClosePartition");
    if (!defaults || !enumerate || !getData || !closePartition) {
        std::fputs("Required hvlib exports are unavailable\n", stderr);
        FreeLibrary(library);
        return 4;
    }
    VmConfig config{};
    if (!defaults(&config)) {
        std::fputs("SdkGetDefaultConfig failed\n", stderr);
        FreeLibrary(library);
        return 5;
    }
    config.readMethod = 0;
    config.writeMethod = 2;
    config.forceFreezeCpu = FALSE;
    config.pausePartition = FALSE;
    config.reloadDriver = FALSE;
    unsigned long long count = 0;
    auto handles = enumerate(&count, &config);
    if (!handles || count > 256) {
        std::fputs("Partition enumeration failed\n", stderr);
        FreeLibrary(library);
        return 6;
    }
    int found = -1;
    bool duplicate = false;
    for (unsigned long long i = 0; i < count; ++i) {
        wchar_t* name = nullptr;
        if (getData(handles[i], 1, &name) && name && !std::wcscmp(name, argv[2])) {
            if (found >= 0) duplicate = true;
            found = static_cast<int>(i);
        }
    }
    for (unsigned long long i = 0; i < count; ++i) closePartition(handles[i]);
    FreeLibrary(library);
    if (duplicate) {
        std::fputs("Multiple partitions have the requested name\n", stderr);
        return 7;
    }
    if (found < 0) {
        std::fputs("VM name was not found in the current hvlib partition list\n", stderr);
        return 8;
    }
    std::printf("%d\n", found);
    return 0;
}
