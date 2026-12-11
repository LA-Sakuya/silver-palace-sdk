// project: basilica, file: lua-extract/dump_lua_shim.cpp, language: C++20
// runtime: SilverPalaceClient-Win64-Shipping.exe (UE5.4, statically-linked Lua 5.4 + UnLua).
// Delivery: TPGate `.shims` LoadLibraryA (same path as esp/damage_esp_shim.cpp). Also exports
// AnomalyStart for the manual-map path. Both entry points run RunInit() on a worker thread.
//
// Purpose: dump every Lua chunk (source OR bytecode) the moment it enters the VM, by hooking
// luaL_loadbufferx(L, buff, size, name, mode). UnLua feeds decrypted script bytes straight into
// luaL_loadbuffer -> luaL_loadbufferx, so this captures the real scripts regardless of pak
// encryption / server-delivered pak keys -- the client already decrypted them to get here.
// Read-only: we copy (buff,size) out then call the original unchanged.
//
// Addresses are from Ghidra on the decrypted exe (imagebase 0x140000000). We resolve at runtime
// as GetModuleHandle(main exe) + RVA, then verify the entry byte-signature; on mismatch we
// pattern-scan the module for the signature (survives a layout drift between the reconstructed
// decrypted exe and the live image).

#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <string>
#include <set>
#include <mutex>

#include "MinHook.h"

// ---- Ghidra-derived (imagebase 0x140000000) -------------------------------------------------
namespace {
constexpr uintptr_t kImageBase          = 0x140000000ull;
constexpr uintptr_t kLoadbufferxVA      = 0x148d62740ull;   // luaL_loadbufferx (FUN_148d62740)
// Full-body masked signature of luaL_loadbufferx (the decrypted exe is a rebuilt image whose
// RVAs are shifted vs the live module, so base+RVA is unreliable -> we masked-scan instead).
// Skeleton: sub rsp,48 / mov rax,[rsp+70] / mov [rsp+30],rdx / lea rdx,[getS] / mov [rsp+38],r8 /
// lea r8,[rsp+30] / mov [rsp+20],rax / call lua_load. '?' bytes wildcard the two rel32 operands.
const unsigned char kLoadbufferxSig[] = {
    0x48,0x83,0xEC,0x48, 0x48,0x8B,0x44,0x24,0x70, 0x48,0x89,0x54,0x24,0x30,
    0x48,0x8D,0x15, 0x00,0x00,0x00,0x00, 0x4C,0x89,0x44,0x24,0x38,
    0x4C,0x8D,0x44,0x24,0x30, 0x48,0x89,0x44,0x24,0x20, 0xE8, 0x00,0x00,0x00 };
const char kLoadbufferxMask[] = "xxxxxxxxxxxxxxxxx????xxxxxxxxxxxxxxxx???";
constexpr size_t kLoadbufferxSigLen = sizeof(kLoadbufferxSig);

constexpr wchar_t kDumpRoot[] = L"F:\\JB_Testing\\basilica\\lua-extract\\dumped_scripts";
constexpr wchar_t kLogPath[]  = L"F:\\JB_Testing\\basilica\\lua-extract\\dump_lua_log.txt";

void LogLine(const char* msg) {
    HANDLE f = CreateFileW(kLogPath, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    SetFilePointer(f, 0, nullptr, FILE_END);
    DWORD n = 0; char line[1024];
    int len = wsprintfA(line, "%s\r\n", msg);
    WriteFile(f, line, len, &n, nullptr);
    CloseHandle(f);
}

// ---- dump bookkeeping -----------------------------------------------------------------------
std::mutex g_mu;
std::set<std::string> g_seen;
uint64_t g_count = 0;

// Turn a Lua chunkname ("@Game/Content/Script/Foo.lua", "=[C]", "Bar") into a safe relative path
// under kDumpRoot, creating intermediate directories. Returns false for empty/unnameable chunks.
bool ChunkNameToPath(const char* name, std::wstring& out) {
    std::string s = (name && *name) ? name : "anon";
    if (s[0] == '@' || s[0] == '=') s.erase(0, 1);
    // sanitize: keep alnum / _ . - and path separators; map the rest to '_'
    std::string rel;
    for (char c : s) {
        if (c == '/' || c == '\\') rel.push_back('\\');
        else if (isalnum((unsigned char)c) || c == '_' || c == '.' || c == '-') rel.push_back(c);
        else rel.push_back('_');
    }
    if (rel.empty()) return false;
    // ensure a .lua / .luac extension
    bool looks_lua = rel.size() >= 4 && (rel.rfind(".lua") == rel.size() - 4);
    std::wstring w(kDumpRoot);
    w += L"\\";
    for (char c : rel) w.push_back((wchar_t)(unsigned char)c);
    if (!looks_lua) w += L".lua";
    // create directory tree
    for (size_t i = wcslen(kDumpRoot) + 1; i < w.size(); ++i) {
        if (w[i] == L'\\') { std::wstring d = w.substr(0, i); CreateDirectoryW(d.c_str(), nullptr); }
    }
    out.swap(w);
    return true;
}

void DumpChunk(const char* buff, size_t size, const char* name) {
    if (!buff || size == 0 || size > (64u << 20)) return;
    bool is_bytecode = size >= 4 && (unsigned char)buff[0] == 0x1b
                       && buff[1] == 'L' && buff[2] == 'u' && buff[3] == 'a';
    std::string key = name ? name : "";
    key += "|"; key += std::to_string(size);
    {
        std::lock_guard<std::mutex> lk(g_mu);
        if (g_seen.count(key)) return;   // same chunk reloaded -> skip
        g_seen.insert(key);
        ++g_count;
    }
    std::wstring path;
    if (!ChunkNameToPath(name, path)) return;
    if (is_bytecode && path.size() > 4) path += L"c";  // .lua -> .luac
    HANDLE f = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    DWORD n = 0; WriteFile(f, buff, (DWORD)size, &n, nullptr);
    CloseHandle(f);
    char log[700];
    wsprintfA(log, "[%llu] %s  size=%u  %s", (unsigned long long)g_count,
              name ? name : "(null)", (unsigned)size, is_bytecode ? "BYTECODE" : "source");
    LogLine(log);
}

// ---- hook -----------------------------------------------------------------------------------
using loadbufferx_t = int (*)(void* L, const char* buff, size_t size, const char* name, const char* mode);
loadbufferx_t g_orig_loadbufferx = nullptr;

int Hooked_loadbufferx(void* L, const char* buff, size_t size, const char* name, const char* mode) {
    __try { DumpChunk(buff, size, name); } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return g_orig_loadbufferx(L, buff, size, name, mode);
}

// ---- resolve target in the live main module -------------------------------------------------
uintptr_t ModuleBaseAndSize(size_t* out_size) {
    HMODULE h = GetModuleHandleW(nullptr);  // SilverPalaceClient-Win64-Shipping.exe
    auto base = (uintptr_t)h;
    auto dos = (IMAGE_DOS_HEADER*)base;
    auto nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    if (out_size) *out_size = nt->OptionalHeader.SizeOfImage;
    return base;
}

bool SigMatch(const unsigned char* at) {
    for (size_t i = 0; i < kLoadbufferxSigLen; ++i)
        if (kLoadbufferxMask[i] == 'x' && at[i] != kLoadbufferxSig[i]) return false;
    return true;
}

uintptr_t ResolveLoadbufferx() {
    size_t img = 0;
    uintptr_t base = ModuleBaseAndSize(&img);
    // Masked-scan the whole module; collect every match so we can detect ambiguity.
    uintptr_t first = 0; int hits = 0;
    for (uintptr_t p = base; p < base + img - kLoadbufferxSigLen; ++p) {
        __try {
            if (SigMatch((const unsigned char*)p)) {
                ++hits;
                if (!first) first = p;
                char b[160];
                long long delta = (long long)(p - base) - (long long)(kLoadbufferxVA - kImageBase);
                wsprintfA(b, "  match @ %p  (module+0x%llx, delta vs ghidra RVA = %lld)",
                          (void*)p, (unsigned long long)(p - base), delta);
                LogLine(b);
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
    char c[64]; wsprintfA(c, "loadbufferx masked matches: %d", hits); LogLine(c);
    return (hits == 1) ? first : (hits > 1 ? first : 0);  // prefer unique; if >1, take first (logged)
}

DWORD RunInit() {
    LogLine("dump_lua_shim init");
    if (MH_Initialize() != MH_OK) { LogLine("MH_Initialize failed"); return 1; }
    uintptr_t target = ResolveLoadbufferx();
    if (!target) { LogLine("luaL_loadbufferx not resolved"); return 1; }
    char b[128]; wsprintfA(b, "luaL_loadbufferx @ %p", (void*)target); LogLine(b);
    if (MH_CreateHook((void*)target, (void*)&Hooked_loadbufferx,
                      (void**)&g_orig_loadbufferx) != MH_OK) { LogLine("MH_CreateHook failed"); return 1; }
    if (MH_EnableHook((void*)target) != MH_OK) { LogLine("MH_EnableHook failed"); return 1; }
    LogLine("hook enabled -- capturing chunks");
    return 0;
}

}  // namespace

extern "C" __declspec(dllexport) DWORD WINAPI AnomalyStart(const void*) { return RunInit(); }

BOOL APIENTRY DllMain(HMODULE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH)
        CreateThread(nullptr, 0, [](LPVOID) -> DWORD { return RunInit(); }, nullptr, 0, nullptr);
    return TRUE;
}
