#pragma once
#include <windows.h>
#include <cstdint>
// Marker is process-local to the DLL which actually implements the EXDI server.
bool SkTransportActive();
uint64_t SkTransportEpoch();
int SkTransportVtl();
HRESULT SkSelectVtl(unsigned vtl);
