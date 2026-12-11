// project: basilica, file: esp/damage_esp_shim.cpp, language: C++20
// runtime: manually mapped into SilverPalaceClient-Win64-Shipping.exe via
// tools/anomaly-inject.exe --delivery hijack --core esp\damage_esp_shim.dll
//
// Read-only damage/HP observer. Hooks USPHotfixComponentBase::OnTakenDamageExecutePre so every
// local hit this client processes is logged with its real FSPHotfixDamageContext fields, and
// polls USPBluePrintComponentBase::GetAttributeValue for HP/MaxHP on whatever actor pointers show
// up in those contexts. Nothing here writes back into the game's memory, calls any Set* method,
// or touches outgoing network data -- it is pure observation, the PvE-only / no-server-mismatch
// boundary this project has kept throughout.
//
// Provenance of the addresses below: static SDK analysis only (Dumper-7 dump under ../sdk), done
// while the game was not running, so every RVA is unverified. The game has not been online since
// this file was written -- FILL markers throughout point at exactly what needs confirming with
// the process actually up (breakpoint on the hook, log the first few calls, compare against what
// the UI shows for the same hit).
//
// Field/method provenance (from ../sdk/CppSDK/SDK, found via sub-agent research this session):
//   USPHotfixComponentBase::OnTakenDamageExecutePre(FSPHotfixDamageContext&)
//     -- SPGameFramework_classes.hpp, class USPHotfixComponentBase : USPBluePrintComponentBase
//   FSPHotfixDamageContext
//     -- SPGameFramework_structs.hpp:40508 -- ActualDamage @0x38, bCritical @0x29, bDefused @0x3C,
//        Causer/Instigator/DefenseOwner (AActor*) @0x10/0x18/0x20, HitType, DamageBlockType
//   USPBluePrintComponentBase::GetAttributeValue(const AActor*, int32 AttributeID) -> double
//     -- SPGameFramework_classes.hpp:2391 -- ESPAttributeType::HP=2, MAXHP=1

#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <string>

#include "anomaly/core_api.h"
#include "third_party/minhook/include/MinHook.h"
#include "overlay_render.h"

namespace {

// ---------------------------------------------------------------------------------------------
// Layout mirrors FSPHotfixDamageContext as dumped. FILL: re-verify every offset once the game is
// up -- Dumper-7's own numbers are trusted, but padding/alignment slips are exactly the kind of
// thing that only shows up when you read real memory and the float looks like garbage.
// ---------------------------------------------------------------------------------------------
struct FSPHotfixDamageContext {
    std::byte _pad_0[0x10];
    void* Causer;          // AActor*, 0x10
    void* Instigator;      // AActor*, 0x18
    void* DefenseOwner;    // AActor*, 0x20
    std::byte _pad_28[0x1];
    bool bCritical;         // 0x29
    std::byte _pad_2a[0xE];
    float ActualDamage;    // 0x38
    bool bDefused;          // 0x3C
    // Remaining fields (HitType, DamageBlockType, ...) are not needed for this observer and are
    // intentionally left unmapped -- do not read past this struct's real size without padding it
    // out first, the tail is FILL.
};

// GetAttributeValue's real calling convention/vtable slot is unconfirmed -- FILL once the game
// is running: break on a call site that reads a known-visible HP value (e.g. the player's own
// HUD bar) and read the actual `this`/argument registers off the stack.
using GetAttributeValueFn = double(__fastcall*)(void* self, const void* actor, int32_t attribute_id);
using OnTakenDamageExecuteFn = bool(__fastcall*)(void* self, FSPHotfixDamageContext* context);

constexpr int32_t kAttributeHp = 2;
constexpr int32_t kAttributeMaxHp = 1;

// FILL: these addresses are not known yet. They have to come from a live process -- either
// pattern-scanning for the function prologue (Dumper-7's Mappings/IDAMappings output under
// ../sdk gives you the mangled symbol to search IDA for) or walking the vtable Dumper-7 recorded
// for USPHotfixComponentBase/USPBluePrintComponentBase. Do not guess a hardcoded RVA here; the
// previous two attempts in this project (manual_map CreateRemoteThread, dwmapi proxy) both burned
// a full cycle on an unverified guess, that mistake does not get a third repeat.
void* g_on_taken_damage_target = nullptr;      // FILL
void* g_get_attribute_value_target = nullptr;  // FILL

OnTakenDamageExecuteFn g_on_taken_damage_original = nullptr;
GetAttributeValueFn g_get_attribute_value_original = nullptr;

HANDLE g_log_file = INVALID_HANDLE_VALUE;

void LogLine(const char* fmt, ...) {
    if (g_log_file == INVALID_HANDLE_VALUE) return;
    char buffer[512];
    va_list args;
    va_start(args, fmt);
    const int written = vsnprintf(buffer, sizeof(buffer) - 2, fmt, args);
    va_end(args);
    if (written <= 0) return;
    buffer[written] = '\n';
    DWORD actually_written{};
    WriteFile(g_log_file, buffer, static_cast<DWORD>(written) + 1, &actually_written, nullptr);
}

// Detour: log the hit, then call through to the real game logic unmodified. Returning the
// original's own return value, unmodified, is what keeps this read-only -- there is no code path
// here that changes ActualDamage, bCritical, or anything else before the original runs.
bool __fastcall OnTakenDamageExecutePreDetour(void* self, FSPHotfixDamageContext* context) {
    if (context != nullptr) {
        LogLine(
            "hit causer=%p defense_owner=%p actual_damage=%.2f crit=%d defused=%d",
            context->Causer, context->DefenseOwner, context->ActualDamage,
            context->bCritical ? 1 : 0, context->bDefused ? 1 : 0);
        basilica::overlay::PushDamageSample(context->ActualDamage, context->bCritical);

        // Read HP/MaxHP for the actor that was hit, purely for display -- see FILL note above,
        // this call will crash or return garbage until g_get_attribute_value_target is real.
        if (g_get_attribute_value_original != nullptr && context->DefenseOwner != nullptr) {
            const double hp = g_get_attribute_value_original(self, context->DefenseOwner, kAttributeHp);
            const double max_hp =
                g_get_attribute_value_original(self, context->DefenseOwner, kAttributeMaxHp);
            LogLine("  defense_owner hp=%.1f/%.1f", hp, max_hp);
        }
    }

    return g_on_taken_damage_original(self, context);
}

bool InstallHook(void* target, void* detour, void** original_out) {
    if (target == nullptr) return false;
    if (MH_CreateHook(target, detour, original_out) != MH_OK) return false;
    return MH_EnableHook(target) == MH_OK;
}

// Never actually taken. Anomaly's manual-map loader refuses an image that imports no
// _CxxThrowException at all (see ../notes/history.md / ../shim/manualmap_shim.cpp for why), so
// this keeps a real import entry alive without ever throwing at runtime.
__declspec(noinline) void ForceCxxImportEdge(volatile int selector) {
    if (selector == 0x5A5A5A5A) {
        throw 1;
    }
}

}  // namespace

namespace {

// Shared by both entry paths: Anomaly's manual-map delivery calls AnomalyStart explicitly (the
// image is never run through the normal Windows loader, so DllMain never fires for it); TPGate's
// `shims` config field instead does a plain LoadLibraryA, which runs DllMain(DLL_PROCESS_ATTACH)
// and nothing else -- there is no AnomalyStart call in that path. Keeping one init body means
// either delivery mechanism gets the same hooks installed the same way.
DWORD RunInit() {
    g_log_file = CreateFileW(
        L"F:\\JB_Testing\\basilica\\esp\\damage_esp_log.txt",
        GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);

    ForceCxxImportEdge(0);

    if (MH_Initialize() != MH_OK) {
        LogLine("MH_Initialize failed");
        return ERROR_INTERNAL_ERROR;
    }

    // FILL: both targets are nullptr until someone fills g_on_taken_damage_target /
    // g_get_attribute_value_target in from a live process. Until then this intentionally does
    // nothing destructive -- InstallHook no-ops on a null target rather than hooking address 0.
    const bool damage_hooked = InstallHook(
        g_on_taken_damage_target,
        reinterpret_cast<void*>(&OnTakenDamageExecutePreDetour),
        reinterpret_cast<void**>(&g_on_taken_damage_original));
    LogLine("OnTakenDamageExecutePre hook %s", damage_hooked ? "installed" : "SKIPPED (target unresolved)");

    if (g_get_attribute_value_target != nullptr) {
        g_get_attribute_value_original =
            reinterpret_cast<GetAttributeValueFn>(g_get_attribute_value_target);
    }

    const bool overlay_installed = basilica::overlay::Install();
    LogLine("overlay %s", overlay_installed ? "installed (Insert to toggle)" : "FAILED to install");

    return ERROR_SUCCESS;
}

}  // namespace

extern "C" __declspec(dllexport) DWORD WINAPI AnomalyStart(const AnomalyStartInfo* start_info) {
    (void)start_info;
    return RunInit();
}

extern "C" __declspec(dllexport) void AnomalyManualMapCxxThrow(void* exception_object, void* throw_info) {
    (void)exception_object;
    (void)throw_info;
    __fastfail(FAST_FAIL_FATAL_APP_EXIT);
}

BOOL APIENTRY DllMain(HMODULE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        // Run init on its own thread: DllMain must return quickly and must not call LoadLibrary
        // or do heavy work under the loader lock (MinHook + the overlay's D3D hook both do).
        CreateThread(nullptr, 0, [](LPVOID) -> DWORD { RunInit(); return 0; }, nullptr, 0, nullptr);
    }
    return TRUE;
}
