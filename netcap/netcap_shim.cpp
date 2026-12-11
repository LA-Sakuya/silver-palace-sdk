// project: basilica, file: netcap/netcap_shim.cpp, language: C++20
// runtime: manually mapped into SilverPalaceClient-Win64-Shipping.exe via
// tools/anomaly-inject.exe --delivery hijack (same delivery as ../shim/manualmap_shim.cpp;
// see ../README.md and ../notes/history.md for why plain CreateRemoteThread gets killed here)
//
// Purpose: passively record the plaintext of SilverNetPlugin frames AFTER AEAD decryption,
// for later protocol analysis. Read-only -- nothing sent to the server is touched, nothing
// received is modified before the game sees it. This never forges or edits any value; it only
// observes what the game already decided to show itself.
//
// STATUS: skeleton, not yet runnable against the real binary. Every FILL below needs a value
// that can only come from looking at SilverPalaceClient-Win64-Shipping.exe (or whatever module
// SilverNetPlugin's native code actually lives in) with IDA/Ghidra/x64dbg while the game is
// running and connected. See README.md in this directory for exactly how to find each one and
// why static analysis of the Dumper-7 SDK could not supply them.
//
// Why these values aren't in the SDK: SilverNetPlugin.NetForSilver (UNetForSilver) reflects as
// a UObject with ONE property -- a 0x2B8-byte opaque pad, no reflected fields at all. The only
// reflected method in the whole module is SilverTestEventSink::OnNetEvent(FNetConnCallBackParam),
// a connection-status sink (ENetEventType/ENetLinkReason, no payload/length field) -- not a data
// path. Every send/receive/decrypt function is plain native C++, invisible to UObject reflection,
// so Dumper-7 cannot name them; only live debugging can.

#include <windows.h>
#include <cstdio>
#include <cstdint>
#include <atomic>

#include "minhook/include/MinHook.h"
#include "anomaly/core_api.h"  // FILL: path resolved via ../shim's build.bat -I; see README.md

namespace {

// Same trick as ../shim/manualmap_shim.cpp: forces a real _CxxThrowException import entry so
// Anomaly's manual-map ABI check ("core image does not import _CxxThrowException") passes.
// Never actually taken.
__declspec(noinline) void ForceCxxImportEdge(volatile int selector) {
    if (selector == 0x5A5A5A5A) {
        throw 1;
    }
}

// Where captured frames land. One file per frame, named by a monotonically increasing counter
// plus a tick timestamp, so ordering survives even if two frames land in the same millisecond.
constexpr wchar_t kCaptureDir[] = L"F:\\JB_Testing\\basilica\\netcap\\captures";

std::atomic<uint64_t> g_frame_counter{0};

void WriteCapture(const char* tag, const void* data, size_t size) {
    wchar_t path[512];
    const uint64_t index = g_frame_counter.fetch_add(1, std::memory_order_relaxed);
    wsprintfW(path, L"%s\\%08llu_%s_%08lu.bin", kCaptureDir, index,
              tag[0] == 'r' ? L"recv" : L"send", GetTickCount());
    const HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                     FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    WriteFile(file, data, static_cast<DWORD>(size), &written, nullptr);
    CloseHandle(file);
}

// FILL: real signature of the function that hands decrypted receive-side plaintext to the
// rest of the engine. Candidate hunting strategy (see README.md "怎么找这个函数" section):
//   1. Break on DecryptFailed / SequenceRejected handling (ENetLinkReason 36-38) -- the AEAD
//      decrypt call is right before whatever sets that reason on failure.
//   2. The function that calls it (this one) is the plaintext consumer we want.
// Assumed shape for now: a plain cdecl/thiscall-ish call taking a connection handle, a buffer
// pointer and a length -- THIS IS A GUESS, confirm real calling convention and arg order before
// relying on it. x64 has only one calling convention (fastcall-like, first 4 args in registers)
// so the main unknowns are: is there an implicit `this` in rcx, and which register/arg is the
// buffer vs. the length vs. an out-param.
using RecvPlaintextFn = void(__fastcall*)(void* conn, const uint8_t* data, uint32_t length);
RecvPlaintextFn g_real_recv_plaintext = nullptr;

void __fastcall HookedRecvPlaintext(void* conn, const uint8_t* data, uint32_t length) {
    // Record first, then call through unchanged -- if the real function crashes or the game
    // detects something wrong afterwards, we still have the frame that led to it.
    if (data != nullptr && length > 0 && length < (16u * 1024 * 1024)) {
        WriteCapture("recv", data, length);
    }
    g_real_recv_plaintext(conn, data, length);
}

// FILL: same idea for the send side -- the function that takes the engine's plaintext request
// right before it gets handed to the AEAD encrypt step. Lower priority than recv: the client's
// own outgoing messages are already known to this process (it built them), the point of
// capturing them is only to see the wire *format* (field order, framing) alongside what the
// server sends back for the same logical request.
using SendPlaintextFn = void(__fastcall*)(void* conn, const uint8_t* data, uint32_t length);
SendPlaintextFn g_real_send_plaintext = nullptr;

void __fastcall HookedSendPlaintext(void* conn, const uint8_t* data, uint32_t length) {
    if (data != nullptr && length > 0 && length < (16u * 1024 * 1024)) {
        WriteCapture("send", data, length);
    }
    g_real_send_plaintext(conn, data, length);
}

}  // namespace

extern "C" __declspec(dllexport) DWORD WINAPI AnomalyStart(const AnomalyStartInfo* start_info) {
    (void)start_info;
    ForceCxxImportEdge(0);

    CreateDirectoryW(kCaptureDir, nullptr);

    if (MH_Initialize() != MH_OK) {
        return 1;
    }

    // FILL: these two addresses have to be resolved at runtime, not hardcoded as a fixed RVA --
    // ASLR/version differences will move them. Preferred approach once the function signature
    // is confirmed under a debugger: a short byte-pattern scan over the module's .text section
    // (see README.md for pattern-finding notes) rather than GetProcAddress, since neither
    // function is exported.
    void* const recv_plaintext_target = nullptr;  // FILL
    void* const send_plaintext_target = nullptr;  // FILL

    DWORD last_error = 0;
    if (recv_plaintext_target != nullptr) {
        if (MH_CreateHook(recv_plaintext_target, &HookedRecvPlaintext,
                           reinterpret_cast<void**>(&g_real_recv_plaintext)) != MH_OK) {
            last_error = 2;
        } else {
            MH_EnableHook(recv_plaintext_target);
        }
    }
    if (send_plaintext_target != nullptr) {
        if (MH_CreateHook(send_plaintext_target, &HookedSendPlaintext,
                           reinterpret_cast<void**>(&g_real_send_plaintext)) != MH_OK) {
            last_error = last_error == 0 ? 3 : last_error;
        } else {
            MH_EnableHook(send_plaintext_target);
        }
    }

    // Marker file so a run can be confirmed (manualmap_shim.cpp in ../shim uses the same trick)
    // without needing OpenProcess/module enumeration on a process that may deny both.
    {
        wchar_t marker[256];
        wsprintfW(marker, L"F:\\JB_Testing\\basilica\\netcap\\netcap_start_fired_%lu.txt", last_error);
        const HANDLE h = CreateFileW(marker, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                      FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }

    return last_error;
}

extern "C" __declspec(dllexport) void AnomalyManualMapCxxThrow(void* exception_object, void* throw_info) {
    (void)exception_object;
    (void)throw_info;
    __fastfail(FAST_FAIL_FATAL_APP_EXIT);  // unreachable, same as ../shim/manualmap_shim.cpp
}

BOOL APIENTRY DllMain(HMODULE, DWORD, LPVOID) {
    return TRUE;
}
