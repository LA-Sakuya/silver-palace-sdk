// project: basilica, file: shim/manualmap_shim.cpp, language: C++20
// runtime: manually mapped into SilverPalaceClient-Win64-Shipping.exe via
// tools/anomaly-inject.exe --delivery hijack (see ../notes/history.md for why)
//
// Carries an arbitrary payload DLL (currently Dumper-7, see kDumper7Path) into the already
// running game process without ever calling CreateRemoteThread. anomaly-inject's ThreadHijack
// delivery parks this entry point on a thread the TARGET already owns -- one sitting in an
// ntdll syscall stub -- by rewriting that thread's RIP, running the trampoline in place, then
// restoring the thread exactly as it was. No new thread is ever created, so there is no
// "unbacked start address" for a self-check to flag, which is what killed the first attempt
// (plain CreateRemoteThread manual-map, see ../notes/history.md).
//
// What it defeats: thread-start-address heuristics and loader-visibility checks (this image
// never appears in the module list). What it does NOT defeat: a check that walks live thread
// CONTEXTs and samples one mid-hijack (narrow race, not zero), or anything hashing ntdll's
// syscall stub bytes against what a given call site's CONTEXT.Rip should be.

#include <windows.h>
#include "anomaly/core_api.h"

namespace {
constexpr wchar_t kDumper7Path[] = L"D:\\Tools\\Dumper-7-7.1.0\\Dumper-7.dll";

__declspec(noinline) void ForceCxxImportEdge(volatile int selector) {
    if (selector == 0x5A5A5A5A) {
        throw 1;  // dead code; only exists to keep a real _CxxThrowException import entry
    }
}
}  // namespace

extern "C" __declspec(dllexport) DWORD WINAPI AnomalyStart(const AnomalyStartInfo* start_info) {
    (void)start_info;

    {
        const HANDLE marker = CreateFileW(
            L"F:\\JB_Testing\\basilica\\notes\\hijack_start_fired.txt",
            GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (marker != INVALID_HANDLE_VALUE) CloseHandle(marker);
    }

    ForceCxxImportEdge(0);

    const HMODULE dumper = LoadLibraryW(kDumper7Path);
    return dumper != nullptr ? 0u : GetLastError();
}

extern "C" __declspec(dllexport) void AnomalyManualMapCxxThrow(void* exception_object, void* throw_info) {
    (void)exception_object;
    (void)throw_info;
    __fastfail(FAST_FAIL_FATAL_APP_EXIT);  // unreachable: ForceCxxImportEdge never actually throws
}

BOOL APIENTRY DllMain(HMODULE, DWORD, LPVOID) {
    return TRUE;
}
