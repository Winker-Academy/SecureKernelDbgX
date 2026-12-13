#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <dbgeng.h>
#include <wrl/client.h>
#include <map>
#include <optional>
#include "core.h"
#include "transport.h"
using Microsoft::WRL::ComPtr;

namespace {
sk::Gate gate;
uint64_t boundEpoch = 0;
std::optional<sk::Image> image;
std::map<ULONG, ComPtr<IDebugBreakpoint>> points;
void check(HRESULT hr, const char* op) {
    if (FAILED(hr)) { char text[256]; sprintf_s(text, "%s failed: HRESULT 0x%08lX", op, static_cast<unsigned long>(hr)); throw std::runtime_error(text); }
}
template<class T> ComPtr<T> query(IDebugClient* c) {
    ComPtr<T> p; check(c->QueryInterface(IID_PPV_ARGS(&p)), "QueryInterface"); return p;
}
struct Api {
    IDebugClient* client;
    ComPtr<IDebugControl> control;
    ComPtr<IDebugDataSpaces> memory;
    ComPtr<IDebugSystemObjects3> systems;
    ComPtr<IDebugSymbols> symbols;
    explicit Api(IDebugClient* c) : client(c), control(query<IDebugControl>(c)), memory(query<IDebugDataSpaces>(c)),
        systems(query<IDebugSystemObjects3>(c)), symbols(query<IDebugSymbols>(c)) {}
    void print(const std::string& s) { control->Output(DEBUG_OUTPUT_NORMAL, "%s\n", s.c_str()); }
    void noBreakpoints() {
        ULONG count{}; check(control->GetNumberBreakpoints(&count), "GetNumberBreakpoints");
        sk::require(count == 0 && points.empty(), "Remove all WinDbg and extension breakpoints before this operation.");
    }
    void guard() {
        ULONG cls{}, qualifier{}, status{}, count{}, id{}, cpu{};
        check(control->GetDebuggeeType(&cls, &qualifier), "GetDebuggeeType");
        check(control->GetExecutionStatus(&status), "GetExecutionStatus");
        check(systems->GetNumberSystems(&count), "GetNumberSystems");
        check(systems->GetCurrentSystemId(&id), "GetCurrentSystemId");
        sk::require(SkTransportActive(), "Refused: this engine is not using the SK in-process EXDI adapter. No MSR sent.");
        if (!gate.owned) {
            sk::require(cls == DEBUG_CLASS_KERNEL && qualifier == DEBUG_KERNEL_EXDI_DRIVER && count == 1,
                "Expected one EXDI target using the SK transport.");
            gate.owned = true; gate.system = id; boundEpoch = SkTransportEpoch();
        }
        sk::require(boundEpoch == SkTransportEpoch(), "Transport generation changed. Start a fresh debugger session.");
        gate.check(cls, qualifier, status, count, id);
        if (gate.vtl != SkTransportVtl()) { image.reset(); gate.vtl = SkTransportVtl(); }
        check(control->GetNumberProcessors(&cpu), "GetNumberProcessors");
        sk::require(cpu == 1, "This adapter requires one virtual CPU.");
        // Prevent the engine from supplying executable bytes from a local image.
        check(control->AddEngineOptions(DEBUG_ENGOPT_DISALLOW_IMAGE_FILE_MAPPING), "Disable image-file fallback");
    }
    sk::Bytes read(uint64_t addr, size_t size) {
        sk::require(size > 0 && size <= 0x100000, "Invalid read size.");
        sk::Bytes b(size); ULONG done{};
        check(memory->ReadVirtualUncached(addr, b.data(), static_cast<ULONG>(size), &done), "ReadVirtualUncached");
        sk::require(done == size, "Partial target read. No zero padding."); return b;
    }
    sk::Reader reader() { return [this](auto a, auto n) { return read(a, n); }; }
    uint64_t address(const std::string& s) {
        if (s.find('!') == std::string::npos) return sk::hex(s);
        ULONG64 a{}; check(symbols->GetOffsetByName(s.c_str(), &a), "Resolve symbol"); return a;
    }
    void validate() {
        guard(); sk::require(gate.vtl == 1, "Select the backend VTL1 context with !sk.vtl 1 first.");
        sk::require(image.has_value(), "Bind the current Secure Kernel base with !sk.bind BASE first.");
        sk::require(sk::inspect(reader(), image->base) == *image, "Secure Kernel identity changed. Remove breakpoints and rebind the current base.");
    }
    void range(uint64_t addr, size_t size) {
        validate(); sk::require(image->contains(addr, size), "Address range is outside the validated Secure Kernel image.");
    }
    void dump(uint64_t addr, const sk::Bytes& b) {
        for (size_t i = 0; i < b.size(); i += 16) {
            control->Output(DEBUG_OUTPUT_NORMAL, "%016I64x  ", addr + i);
            for (size_t j = i; j < std::min(b.size(), i + 16); ++j) control->Output(DEBUG_OUTPUT_NORMAL, "%02x ", b[j]);
            print("");
        }
    }
};

const char* helpText = R"(SK experimental WinDbg x64 extension
Launch using Start-SkDebugger.ps1 so WinDbg loads the SK in-process EXDI adapter.
!sk.status              Show session ownership and the engine's last event
!sk.vtl 0|1             Select backend register context; never runs the guest
!sk.bind BASE           Validate a live AMD64 PE + securekernel.pdb RSDS identity
!sk.db ADDRESS [SIZE]   Uncached target bytes within that image (hex size, max 1000)
!sk.eb ADDRESS EXPECTED REPLACEMENT   Compare bytes, write equal-length hex pairs, verify
!sk.bp ADDRESS         Add a code breakpoint in an executable Secure Kernel section
!sk.bl                 List extension-owned breakpoint IDs (IDs in hex)
!sk.bc ID              Remove one extension-owned breakpoint
!sk.go | !sk.step      Revalidate image and breakpoint addresses before resume/step
!sk.reset              Clear binding after all extension breakpoints are removed
ADDRESS accepts hex or a module!symbol name. Symbols are managed by WinDbg.
Uses the existing LiveCloudKd driver: VTL1 stop delivery is NOT independently implemented.
Use only one vCPU and one target. An accepted breakpoint is not a confirmed hit.
Ordinary WinDbg commands bypass these checks. Do not unload with breakpoints installed.
)";

HRESULT dispatch(IDebugClient* client, const char* command, const char* args) {
    ComPtr<IDebugControl> output;
    try {
        output = query<IDebugControl>(client); Api api(client);
        auto a = sk::split(args ? args : ""); const std::string cmd(command);
        auto argc = [&](size_t n) { sk::require(a.size() == n, "Wrong arguments. See !sk.help."); };
        if (cmd == "help") { api.print(helpText); return S_OK; }
        if (cmd == "status") {
            argc(0); ULONG cls{}, qual{}, status{};
            check(api.control->GetDebuggeeType(&cls, &qual), "GetDebuggeeType");
            auto hr = api.control->GetExecutionStatus(&status);
            api.control->Output(DEBUG_OUTPUT_NORMAL, "class=%lu qualifier=%lu execution=%lu (hr=%08lX) owned=%s requested-VTL=%d\n",
                cls, qual, status, hr, gate.owned ? "yes" : "no", gate.vtl);
            api.control->Output(DEBUG_OUTPUT_NORMAL, "SK transport active=%s generation=%I64u backend-VTL=%d\n",
                SkTransportActive() ? "yes" : "no", SkTransportEpoch(), SkTransportVtl());
            ULONG type{}, process{}, thread{}, used{}, descUsed{}; char desc[2048]{};
            DEBUG_LAST_EVENT_INFO_BREAKPOINT extra{};
            hr = api.control->GetLastEventInformation(&type, &process, &thread, &extra, sizeof(extra), &used, desc, sizeof(desc), &descUsed);
            if (SUCCEEDED(hr)) {
                api.print(std::string("Engine last event: ") + desc);
                if (type == DEBUG_EVENT_BREAKPOINT && used == sizeof(extra))
                    api.control->Output(DEBUG_OUTPUT_NORMAL, "Engine reports breakpoint ID %lx; extension-owned=%s (last event, not a new-hit counter).\n",
                        extra.Id, points.contains(extra.Id) ? "yes" : "no");
            } else api.print("No usable last event. No breakpoint hit inferred.");
            return S_OK;
        }
        api.guard();
        if (cmd == "vtl") {
            argc(1); sk::require(a[0] == "0" || a[0] == "1", "VTL must be 0 or 1.");
            api.noBreakpoints();
            gate.vtl = -1; image.reset();
            check(SkSelectVtl(a[0] == "1" ? 1 : 0), "LiveCloudKd context selection");
            gate.vtl = a[0] == "1" ? 1 : 0;
            api.print("Backend context selection accepted. This does not prove guest execution in that VTL. Bind a current live image next.");
        } else if (cmd == "bind") {
            argc(1); sk::require(points.empty(), "Remove extension breakpoints before rebinding.");
            sk::require(gate.vtl == 1, "Select !sk.vtl 1 first.");
            image.reset(); image = sk::inspect(api.reader(), sk::hex(a[0]));
            api.control->Output(DEBUG_OUTPUT_NORMAL, "Live Secure Kernel PE identity validated: base=%016I64x size=%x timestamp=%x\n",
                image->base, image->size, image->timestamp);
            api.print("This validates target-visible bytes, not the backend's VTL implementation. Load matching symbols in WinDbg.");
        } else if (cmd == "db") {
            sk::require(a.size() == 1 || a.size() == 2, "Use !sk.db ADDRESS [HEX_SIZE].");
            auto addr = api.address(a[0]), size = a.size() == 2 ? sk::hex(a[1]) : 0x40;
            sk::require(size && size <= 0x1000, "Read size must be 1..1000 hex.");
            api.range(addr, static_cast<size_t>(size)); api.dump(addr, api.read(addr, static_cast<size_t>(size)));
        } else if (cmd == "eb") {
            argc(3); api.noBreakpoints();
            auto addr = api.address(a[0]); auto expected = sk::hexbytes(a[1]), replacement = sk::hexbytes(a[2]);
            sk::require(expected.size() == replacement.size(), "Expected and replacement byte counts must match.");
            api.range(addr, expected.size());
            sk::require(addr - image->base >= 0x1000, "Editing PE headers is not supported.");
            sk::require(api.read(addr, expected.size()) == expected, "Expected bytes differ. Nothing written.");
            api.print("Writing target bytes; original bytes:"); api.dump(addr, expected);
            ULONG done{}; auto hr = api.memory->WriteVirtualUncached(addr, replacement.data(), static_cast<ULONG>(replacement.size()), &done);
            if (FAILED(hr) || done != replacement.size())
                throw std::runtime_error("Write failed/partial: target MAY have changed. Inspect memory; no automatic rollback attempted.");
            sk::require(api.read(addr, replacement.size()) == replacement, "Write verification failed: target MAY have changed.");
            api.print("Write verified by uncached read-back.");
        } else if (cmd == "bp") {
            argc(1); auto addr = api.address(a[0]); api.range(addr, 1);
            sk::require(image->executable(addr), "Breakpoint address is not in an executable PE section.");
            sk::plausible(api.read(addr, std::min<size_t>(16, image->size - (addr - image->base))));
            for (auto& [id, existing] : points) { ULONG64 offset{}; check(existing->GetOffset(&offset), "Get breakpoint offset"); sk::require(offset != addr, "Breakpoint already tracked."); }
            ComPtr<IDebugBreakpoint> bp; check(api.control->AddBreakpoint(DEBUG_BREAKPOINT_CODE, DEBUG_ANY_ID, &bp), "AddBreakpoint");
            try {
                check(bp->SetOffset(addr), "SetOffset"); check(bp->AddFlags(DEBUG_BREAKPOINT_ENABLED), "Enable breakpoint");
                ULONG id{}; check(bp->GetId(&id), "Get breakpoint ID"); points[id] = bp;
                api.control->Output(DEBUG_OUTPUT_NORMAL, "Breakpoint %lx configured at %016I64x. Backend insertion/hit is not yet verified.\n", id, addr);
            } catch (...) { api.control->RemoveBreakpoint(bp.Get()); throw; }
        } else if (cmd == "bl") {
            argc(0); for (auto& [id, bp] : points) {
                ULONG64 offset{}; check(bp->GetOffset(&offset), "Get breakpoint offset");
                api.control->Output(DEBUG_OUTPUT_NORMAL, "%lx %016I64x configured (not a hit assertion)\n", id, offset);
            }
        } else if (cmd == "bc") {
            argc(1); auto value = sk::hex(a[0]); sk::require(value <= ULONG_MAX, "Invalid breakpoint ID."); auto id = static_cast<ULONG>(value);
            sk::require(points.contains(id), "ID is not owned by this extension.");
            check(api.control->RemoveBreakpoint(points.at(id).Get()), "RemoveBreakpoint"); points.erase(id); api.print("Breakpoint removed.");
        } else if (cmd == "go" || cmd == "step") {
            argc(0); api.validate();
            for (auto& [id, bp] : points) {
                ULONG64 addr{}; check(bp->GetOffset(&addr), "Get breakpoint offset");
                sk::require(image->executable(addr), "Breakpoint moved outside an executable SK section.");
                sk::plausible(api.read(addr, std::min<size_t>(16, image->size - (addr - image->base))));
            }
            check(api.control->SetExecutionStatus(cmd == "go" ? DEBUG_STATUS_GO : DEBUG_STATUS_STEP_INTO), "SetExecutionStatus");
            api.print("Execution requested. Check the actual stop event with !sk.status.");
        } else if (cmd == "reset") {
            argc(0); sk::require(points.empty(), "Remove extension breakpoints before reset."); image.reset(); api.print("Image binding cleared.");
        } else throw std::runtime_error("Unknown extension command.");
        return S_OK;
    } catch (const std::exception& e) {
        if (output) output->Output(DEBUG_OUTPUT_ERROR, "SK: %s\n", e.what());
        return E_FAIL;
    }
}
}

extern "C" __declspec(dllexport) HRESULT CALLBACK DebugExtensionInitialize(PULONG version, PULONG flags) {
    *version = DEBUG_EXTENSION_VERSION(0, 1); *flags = 0; return S_OK;
}
extern "C" __declspec(dllexport) void CALLBACK DebugExtensionNotify(ULONG notify, ULONG64) {
    if (notify == DEBUG_NOTIFY_SESSION_INACTIVE || notify == DEBUG_NOTIFY_SESSION_ACTIVE) {
        gate = {}; image.reset(); points.clear();
    }
}
extern "C" __declspec(dllexport) void CALLBACK DebugExtensionUninitialize() {
    // DbgEng owns active breakpoints. Do not call back into it during DLL unload.
    gate = {}; image.reset(); points.clear();
}
#define SK_COMMAND(name) extern "C" __declspec(dllexport) HRESULT CALLBACK name(IDebugClient* c, PCSTR a) { return dispatch(c, #name, a); }
SK_COMMAND(help) SK_COMMAND(status) SK_COMMAND(vtl) SK_COMMAND(bind)
SK_COMMAND(db) SK_COMMAND(eb) SK_COMMAND(bp) SK_COMMAND(bl) SK_COMMAND(bc) SK_COMMAND(go) SK_COMMAND(step) SK_COMMAND(reset)
