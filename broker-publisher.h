#pragma once
#include "broker-common.h"
#include <atomic>

namespace skbroker {
// ROT table marshaling requires a local object, not the backend's remote proxy.
// Standard IClassFactory marshals the requested interface as a normal return
// value, without re-registering or re-activating the third-party COM class.
class Publisher final : public IClassFactory {
    std::atomic<ULONG> references{1};
    Microsoft::WRL::ComPtr<IUnknown> target;
public:
    explicit Publisher(IUnknown* object) : target(object) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** out) override {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (iid != __uuidof(IUnknown) && iid != __uuidof(IClassFactory)) return E_NOINTERFACE;
        *out = static_cast<IClassFactory*>(this); AddRef(); return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++references; }
    ULONG STDMETHODCALLTYPE Release() override {
        const ULONG remaining = --references; if (!remaining) delete this; return remaining;
    }
    HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* outer, REFIID iid, void** out) override {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION;
        return target ? target->QueryInterface(iid, out) : E_UNEXPECTED;
    }
    HRESULT STDMETHODCALLTYPE LockServer(BOOL) override { return S_OK; }
};
}
