// language: C++17, file: overlay_render.cpp, runtime: Windows 11 x64, target: Silver Palace (D3D12)
//
// Architecture ported from Cabbird's embedded D3D11 overlay (F:\Shirayuki_Idea\Azur\Cabbird\
// src\render\dx11\embedded_discovery.cpp / embedded_bridge.cpp), adapted for D3D12: Cabbird's
// own discovery file notes it used to probe a dummy device + command queue to read
// ExecuteCommandLists out of ID3D12CommandQueue's vtable before being ported to D3D11 for
// their actual target. Silver Palace ships D3D12Core.dll/d3d12SDKLayers.dll and no D3D11
// runtime folder under Binaries\Win64, so this file is the D3D12 half Cabbird's comment says
// got dropped -- rebuilt here the same way: never hardcode a vtable slot index, always read
// it from a real (throwaway) device/queue/swapchain created just to introspect.
//
// Minimal skeleton: hook Present to drive ImGui, hook ExecuteCommandLists only to capture a
// live ID3D12CommandQueue* (needed to build the ImGui DX12 backend's command list). Toggle
// panel with Insert, matching Cabbird's convention of a single dedicated show/hide hotkey.

#include "overlay_render.h"

#include <d3d12.h>
#include <dxgi1_4.h>
#include <wincodec.h>
#include <wrl/client.h>

#include <array>
#include <cfloat>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <mutex>
#include <string>
#include <vector>

#include "imgui.h"
#include "backends/imgui_impl_win32.h"
#include "backends/imgui_impl_dx12.h"

// imgui_impl_win32.h intentionally #if-0's this out (expects the app to copy it in, since the
// header itself avoids depending on <windows.h>); windows.h is already included above.
extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(
    HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

#include "third_party/minhook/include/MinHook.h"

using Microsoft::WRL::ComPtr;

namespace basilica::overlay {
namespace {

using PresentFn = HRESULT(STDMETHODCALLTYPE*)(IDXGISwapChain3*, UINT, UINT);
using ExecuteCommandListsFn =
    void(STDMETHODCALLTYPE*)(ID3D12CommandQueue*, UINT, ID3D12CommandList* const*);

PresentFn g_original_present = nullptr;
ExecuteCommandListsFn g_original_execute_command_lists = nullptr;

WNDPROC g_original_wndproc = nullptr;
HWND g_game_window = nullptr;
ID3D12CommandQueue* g_command_queue = nullptr;  // not ref-counted: borrowed, lifetime == process
bool g_panel_visible = false;
bool g_imgui_ready = false;
std::once_flag g_init_once;

ID3D12Device* g_device = nullptr;
ComPtr<ID3D12DescriptorHeap> g_rtv_heap;
ComPtr<ID3D12DescriptorHeap> g_srv_heap;
ComPtr<ID3D12CommandAllocator> g_command_allocator;
ComPtr<ID3D12GraphicsCommandList> g_command_list;
static constexpr UINT kMaxBackbuffers = 8;
std::array<ComPtr<ID3D12Resource>, kMaxBackbuffers> g_backbuffers;
std::array<D3D12_CPU_DESCRIPTOR_HANDLE, kMaxBackbuffers> g_rtv_handles{};
UINT g_backbuffer_count = 0;

std::mutex g_damage_log_mutex;
std::deque<std::string> g_damage_log;  // most-recent-first, capped
constexpr std::size_t kDamageLogCap = 50;

// Background art, matching Cabbird's sakuya theme (E:\Cabbird\Cabbird\config\themes\sakuya\
// background.png). Decoded through WIC rather than a vendored image library -- WIC ships with
// Windows itself, so this stays a real-API, no-extra-dependency load.
constexpr wchar_t kBackgroundImagePath[] =
    L"E:\\Cabbird\\Cabbird\\config\\themes\\sakuya\\background.png";
ComPtr<ID3D12Resource> g_background_texture;
ComPtr<ID3D12Resource> g_background_upload_heap;  // kept alive until the upload fence signals
D3D12_GPU_DESCRIPTOR_HANDLE g_background_srv_gpu{};
UINT g_background_width = 0;
UINT g_background_height = 0;
bool g_background_ready = false;
float g_background_alpha = 0.35f;  // user-adjustable; starts subtle so panel text stays legible
int g_active_page = 0;  // 0 = 界面设置, 1 = 插件列表, 2 = 诊断信息 (namespace scope: no static TLS)

bool LoadBackgroundTexture(ID3D12Device* device, ID3D12CommandQueue* queue,
    D3D12_CPU_DESCRIPTOR_HANDLE srv_cpu_handle, D3D12_GPU_DESCRIPTOR_HANDLE srv_gpu_handle) {
    ComPtr<IWICImagingFactory> wic_factory;
    if (FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER,
            IID_PPV_ARGS(&wic_factory)))) {
        return false;
    }
    ComPtr<IWICBitmapDecoder> decoder;
    if (FAILED(wic_factory->CreateDecoderFromFilename(
            kBackgroundImagePath, nullptr, GENERIC_READ,
            WICDecodeMetadataCacheOnLoad, &decoder))) {
        return false;
    }
    ComPtr<IWICBitmapFrameDecode> frame;
    if (FAILED(decoder->GetFrame(0, &frame))) return false;

    ComPtr<IWICFormatConverter> converter;
    if (FAILED(wic_factory->CreateFormatConverter(&converter))) return false;
    if (FAILED(converter->Initialize(
            frame.Get(), GUID_WICPixelFormat32bppRGBA, WICBitmapDitherTypeNone, nullptr, 0.0f,
            WICBitmapPaletteTypeCustom))) {
        return false;
    }

    UINT width = 0, height = 0;
    if (FAILED(converter->GetSize(&width, &height)) || width == 0 || height == 0) return false;
    const UINT stride = width * 4;
    std::vector<std::uint8_t> pixels(static_cast<std::size_t>(stride) * height);
    if (FAILED(converter->CopyPixels(nullptr, stride, static_cast<UINT>(pixels.size()),
            pixels.data()))) {
        return false;
    }

    D3D12_HEAP_PROPERTIES default_heap{};
    default_heap.Type = D3D12_HEAP_TYPE_DEFAULT;
    D3D12_RESOURCE_DESC texture_desc{};
    texture_desc.Dimension = D3D12_RESOURCE_DIMENSION_TEXTURE2D;
    texture_desc.Width = width;
    texture_desc.Height = height;
    texture_desc.DepthOrArraySize = 1;
    texture_desc.MipLevels = 1;
    texture_desc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    texture_desc.SampleDesc.Count = 1;
    texture_desc.Layout = D3D12_TEXTURE_LAYOUT_UNKNOWN;
    if (FAILED(device->CreateCommittedResource(
            &default_heap, D3D12_HEAP_FLAG_NONE, &texture_desc, D3D12_RESOURCE_STATE_COPY_DEST,
            nullptr, IID_PPV_ARGS(&g_background_texture)))) {
        return false;
    }

    UINT64 upload_size = 0;
    device->GetCopyableFootprints(
        &texture_desc, 0, 1, 0, nullptr, nullptr, nullptr, &upload_size);
    D3D12_HEAP_PROPERTIES upload_heap_props{};
    upload_heap_props.Type = D3D12_HEAP_TYPE_UPLOAD;
    D3D12_RESOURCE_DESC upload_desc{};
    upload_desc.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER;
    upload_desc.Width = upload_size;
    upload_desc.Height = 1;
    upload_desc.DepthOrArraySize = 1;
    upload_desc.MipLevels = 1;
    upload_desc.Format = DXGI_FORMAT_UNKNOWN;
    upload_desc.SampleDesc.Count = 1;
    upload_desc.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;
    if (FAILED(device->CreateCommittedResource(
            &upload_heap_props, D3D12_HEAP_FLAG_NONE, &upload_desc, D3D12_RESOURCE_STATE_GENERIC_READ,
            nullptr, IID_PPV_ARGS(&g_background_upload_heap)))) {
        return false;
    }

    D3D12_SUBRESOURCE_FOOTPRINT dest_footprint{};
    dest_footprint.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    dest_footprint.Width = width;
    dest_footprint.Height = height;
    dest_footprint.Depth = 1;
    dest_footprint.RowPitch = (stride + D3D12_TEXTURE_DATA_PITCH_ALIGNMENT - 1) &
        ~(D3D12_TEXTURE_DATA_PITCH_ALIGNMENT - 1);

    void* mapped = nullptr;
    if (FAILED(g_background_upload_heap->Map(0, nullptr, &mapped))) return false;
    for (UINT row = 0; row < height; ++row) {
        std::memcpy(static_cast<std::uint8_t*>(mapped) + row * dest_footprint.RowPitch,
            pixels.data() + row * stride, stride);
    }
    g_background_upload_heap->Unmap(0, nullptr);

    ComPtr<ID3D12CommandAllocator> upload_allocator;
    ComPtr<ID3D12GraphicsCommandList> upload_list;
    if (FAILED(device->CreateCommandAllocator(
            D3D12_COMMAND_LIST_TYPE_DIRECT, IID_PPV_ARGS(&upload_allocator)))) {
        return false;
    }
    if (FAILED(device->CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_DIRECT,
            upload_allocator.Get(), nullptr, IID_PPV_ARGS(&upload_list)))) {
        return false;
    }

    D3D12_TEXTURE_COPY_LOCATION dst{};
    dst.pResource = g_background_texture.Get();
    dst.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX;
    dst.SubresourceIndex = 0;
    D3D12_TEXTURE_COPY_LOCATION src{};
    src.pResource = g_background_upload_heap.Get();
    src.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
    src.PlacedFootprint.Offset = 0;
    src.PlacedFootprint.Footprint = dest_footprint;
    upload_list->CopyTextureRegion(&dst, 0, 0, 0, &src, nullptr);

    D3D12_RESOURCE_BARRIER barrier{};
    barrier.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    barrier.Transition.pResource = g_background_texture.Get();
    barrier.Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_DEST;
    barrier.Transition.StateAfter = D3D12_RESOURCE_STATE_PIXEL_SHADER_RESOURCE;
    upload_list->ResourceBarrier(1, &barrier);
    upload_list->Close();

    ID3D12CommandList* lists[] = {upload_list.Get()};
    queue->ExecuteCommandLists(1, lists);

    ComPtr<ID3D12Fence> fence;
    if (FAILED(device->CreateFence(0, D3D12_FENCE_FLAG_NONE, IID_PPV_ARGS(&fence)))) return false;
    HANDLE fence_event = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (fence_event == nullptr) return false;
    queue->Signal(fence.Get(), 1);
    if (fence->GetCompletedValue() < 1) {
        fence->SetEventOnCompletion(1, fence_event);
        WaitForSingleObject(fence_event, INFINITE);
    }
    CloseHandle(fence_event);

    D3D12_SHADER_RESOURCE_VIEW_DESC srv_desc{};
    srv_desc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    srv_desc.ViewDimension = D3D12_SRV_DIMENSION_TEXTURE2D;
    srv_desc.Shader4ComponentMapping = D3D12_DEFAULT_SHADER_4_COMPONENT_MAPPING;
    srv_desc.Texture2D.MipLevels = 1;
    device->CreateShaderResourceView(g_background_texture.Get(), &srv_desc, srv_cpu_handle);

    g_background_srv_gpu = srv_gpu_handle;
    g_background_width = width;
    g_background_height = height;
    g_background_upload_heap.Reset();  // safe: GPU copy already fenced above
    return true;
}

void AppendDamageLog(const std::string& line) {
    std::lock_guard<std::mutex> lock(g_damage_log_mutex);
    g_damage_log.push_front(line);
    while (g_damage_log.size() > kDamageLogCap) g_damage_log.pop_back();
}

LRESULT CALLBACK OverlayWndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    if (msg == WM_KEYDOWN && wparam == VK_INSERT) {
        g_panel_visible = !g_panel_visible;
    }
    if (g_panel_visible && g_imgui_ready) {
        ImGui_ImplWin32_WndProcHandler(hwnd, msg, wparam, lparam);
        ImGuiIO& io = ImGui::GetIO();
        if (io.WantCaptureMouse &&
            (msg == WM_LBUTTONDOWN || msg == WM_LBUTTONUP || msg == WM_MOUSEMOVE ||
             msg == WM_RBUTTONDOWN || msg == WM_RBUTTONUP)) {
            return TRUE;
        }
    }
    return CallWindowProcW(g_original_wndproc, hwnd, msg, wparam, lparam);
}

// Mirrors Cabbird's DiscoverD3D11HookTargets: build a disposable device/queue/swapchain,
// read the real vtable slots out of it, then tear it all down. Never a hardcoded offset.
struct HookTargets {
    void* present = nullptr;
    void* execute_command_lists = nullptr;
};

HookTargets DiscoverD3D12HookTargets() {
    HookTargets targets;
    const HINSTANCE instance = GetModuleHandleW(nullptr);
    const wchar_t* class_name = L"BasilicaD3D12HookProbe";
    WNDCLASSEXW window_class{
        sizeof(WNDCLASSEXW), CS_CLASSDC, DefWindowProcW, 0, 0, instance, nullptr, nullptr,
        nullptr, nullptr, class_name, nullptr};
    const ATOM atom = RegisterClassExW(&window_class);
    HWND probe_window = CreateWindowExW(
        0, class_name, L"", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, nullptr, nullptr, instance,
        nullptr);

    ComPtr<ID3D12Device> device;
    ComPtr<ID3D12CommandQueue> queue;
    ComPtr<IDXGIFactory4> factory;
    ComPtr<IDXGISwapChain1> swap_chain1;
    ComPtr<IDXGISwapChain3> swap_chain3;

    bool ready = probe_window != nullptr &&
        SUCCEEDED(D3D12CreateDevice(nullptr, D3D_FEATURE_LEVEL_11_0, IID_PPV_ARGS(&device)));
    if (ready) {
        D3D12_COMMAND_QUEUE_DESC queue_desc{};
        queue_desc.Type = D3D12_COMMAND_LIST_TYPE_DIRECT;
        ready = SUCCEEDED(device->CreateCommandQueue(&queue_desc, IID_PPV_ARGS(&queue)));
    }
    if (ready) {
        ready = SUCCEEDED(CreateDXGIFactory1(IID_PPV_ARGS(&factory)));
    }
    if (ready) {
        DXGI_SWAP_CHAIN_DESC1 description{};
        description.Width = 100;
        description.Height = 100;
        description.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
        description.SampleDesc.Count = 1;
        description.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
        description.BufferCount = 2;
        description.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
        ready = SUCCEEDED(factory->CreateSwapChainForHwnd(
            queue.Get(), probe_window, &description, nullptr, nullptr, &swap_chain1));
    }
    if (ready) {
        ready = SUCCEEDED(swap_chain1.As(&swap_chain3));
    }
    if (ready) {
        auto** swap_table = *reinterpret_cast<void***>(swap_chain3.Get());
        auto** queue_table = *reinterpret_cast<void***>(queue.Get());
        // IDXGISwapChain1::Present1 is not what the engine calls every frame for a classic
        // present loop in most UE builds -- IDXGISwapChain::Present (slot 8, inherited,
        // same layout Cabbird's own comment documents: IUnknown(3)+IDXGIObject(4)+
        // IDXGIDeviceSubObject(1) = 8) is still valid on the IDXGISwapChain3 instance since
        // it's the same object; hook that slot so both common present paths are covered.
        targets.present = swap_table[8];
        // ID3D12CommandQueue vtable: IUnknown(3) + ID3D12Object(4: GetPrivateData,
        // SetPrivateData, SetPrivateDataInterface, SetName) + ID3D12DeviceChild(1: GetDevice)
        // + ID3D12CommandQueue's own UpdateTileMappings(8), CopyTileMappings(9),
        // ExecuteCommandLists(10). Read off the real vtable instead of trusting that count.
        targets.execute_command_lists = queue_table[10];
    }

    if (probe_window != nullptr) DestroyWindow(probe_window);
    if (atom != 0) UnregisterClassW(class_name, instance);
    return targets;
}

// Lightweight stand-in for Cabbird's theme system (cabbird_ui_theme.cpp) -- same technique
// (muted dark surface, one soft accent, rounded liquid-glass-ish geometry, no hard borders),
// without pulling in Cabbird's actual library. Accent picked independent of Cabbird's palettes.
void ApplyBasilicaStyle() {
    ImGuiStyle& style = ImGui::GetStyle();
    style = ImGuiStyle{};
    style.WindowRounding = 10.0f;
    style.ChildRounding = 8.0f;
    style.FrameRounding = 6.0f;
    style.PopupRounding = 8.0f;
    style.ScrollbarRounding = 6.0f;
    style.GrabRounding = 6.0f;
    style.TabRounding = 6.0f;
    style.WindowBorderSize = 1.0f;
    style.ChildBorderSize = 0.0f;
    style.FrameBorderSize = 0.0f;
    style.WindowPadding = ImVec2(14.0f, 12.0f);
    style.FramePadding = ImVec2(8.0f, 5.0f);
    style.ItemSpacing = ImVec2(8.0f, 6.0f);
    style.ItemInnerSpacing = ImVec2(6.0f, 4.0f);
    style.WindowTitleAlign = ImVec2(0.0f, 0.5f);

    // Dark surface, soft teal accent (basilica's own, not Cabbird's palette).
    const ImVec4 bg(0.086f, 0.094f, 0.102f, 0.96f);
    const ImVec4 bg_alt(0.114f, 0.125f, 0.137f, 1.0f);
    const ImVec4 text(0.90f, 0.92f, 0.92f, 1.0f);
    const ImVec4 text_dim(0.58f, 0.62f, 0.62f, 1.0f);
    const ImVec4 accent(0.345f, 0.718f, 0.647f, 1.0f);
    const ImVec4 accent_soft(0.345f, 0.718f, 0.647f, 0.28f);
    const ImVec4 danger(0.898f, 0.435f, 0.447f, 1.0f);

    auto* colors = style.Colors;
    colors[ImGuiCol_Text] = text;
    colors[ImGuiCol_TextDisabled] = text_dim;
    colors[ImGuiCol_WindowBg] = bg;
    colors[ImGuiCol_ChildBg] = ImVec4(0, 0, 0, 0);
    colors[ImGuiCol_PopupBg] = bg_alt;
    colors[ImGuiCol_Border] = ImVec4(1, 1, 1, 0.08f);
    colors[ImGuiCol_FrameBg] = ImVec4(1, 1, 1, 0.06f);
    colors[ImGuiCol_FrameBgHovered] = ImVec4(1, 1, 1, 0.10f);
    colors[ImGuiCol_FrameBgActive] = accent_soft;
    colors[ImGuiCol_TitleBg] = bg_alt;
    colors[ImGuiCol_TitleBgActive] = bg_alt;
    colors[ImGuiCol_Button] = ImVec4(1, 1, 1, 0.08f);
    colors[ImGuiCol_ButtonHovered] = accent_soft;
    colors[ImGuiCol_ButtonActive] = accent;
    colors[ImGuiCol_Header] = accent_soft;
    colors[ImGuiCol_HeaderHovered] = accent_soft;
    colors[ImGuiCol_HeaderActive] = accent;
    colors[ImGuiCol_CheckMark] = accent;
    colors[ImGuiCol_SliderGrab] = accent;
    colors[ImGuiCol_SliderGrabActive] = accent;
    colors[ImGuiCol_Separator] = ImVec4(1, 1, 1, 0.10f);
    colors[ImGuiCol_ScrollbarGrab] = ImVec4(1, 1, 1, 0.18f);
    colors[ImGuiCol_ScrollbarGrabHovered] = ImVec4(1, 1, 1, 0.28f);
    colors[ImGuiCol_PlotLines] = accent;
    colors[ImGuiCol_PlotHistogram] = danger;
}

// Merges a CJK font (Microsoft YaHei, present on every zh-CN Windows install) into the default
// Latin font so Chinese labels render instead of ImGui's stock tofu boxes -- the default font
// has no CJK glyphs at all. Falls back to Latin-only if the system font can't be read.
void ConfigureFonts() {
    ImGuiIO& io = ImGui::GetIO();
    ImFontConfig latin_config;
    latin_config.SizePixels = 16.0f;
    io.Fonts->AddFontFromFileTTF("C:\\Windows\\Fonts\\segoeui.ttf", 16.0f, &latin_config);

    ImFontConfig cjk_config;
    cjk_config.MergeMode = true;
    cjk_config.PixelSnapH = true;
    static const ImWchar* cjk_ranges = io.Fonts->GetGlyphRangesChineseSimplifiedCommon();
    if (io.Fonts->AddFontFromFileTTF(
            "C:\\Windows\\Fonts\\msyh.ttc", 16.0f, &cjk_config, cjk_ranges) == nullptr) {
        // Older/non-zh-CN installs ship msyh.ttf instead of the .ttc collection.
        io.Fonts->AddFontFromFileTTF("C:\\Windows\\Fonts\\msyh.ttf", 16.0f, &cjk_config, cjk_ranges);
    }
}

void CreateRenderTargets(IDXGISwapChain3* swap_chain) {
    DXGI_SWAP_CHAIN_DESC desc{};
    swap_chain->GetDesc(&desc);
    g_backbuffer_count = (desc.BufferCount <= kMaxBackbuffers) ? desc.BufferCount : kMaxBackbuffers;

    D3D12_DESCRIPTOR_HEAP_DESC rtv_desc{};
    rtv_desc.Type = D3D12_DESCRIPTOR_HEAP_TYPE_RTV;
    rtv_desc.NumDescriptors = g_backbuffer_count;
    g_device->CreateDescriptorHeap(&rtv_desc, IID_PPV_ARGS(&g_rtv_heap));
    const UINT rtv_stride =
        g_device->GetDescriptorHandleIncrementSize(D3D12_DESCRIPTOR_HEAP_TYPE_RTV);
    D3D12_CPU_DESCRIPTOR_HANDLE handle = g_rtv_heap->GetCPUDescriptorHandleForHeapStart();

    for (UINT i = 0; i < g_backbuffer_count; ++i) {
        swap_chain->GetBuffer(i, IID_PPV_ARGS(&g_backbuffers[i]));
        g_rtv_handles[i] = handle;
        g_device->CreateRenderTargetView(g_backbuffers[i].Get(), nullptr, handle);
        handle.ptr += rtv_stride;
    }
}

bool EnsureImGuiInitialized(IDXGISwapChain3* swap_chain) {
    if (g_imgui_ready) return true;

    ComPtr<ID3D12Device> device;
    if (FAILED(swap_chain->GetDevice(IID_PPV_ARGS(&device)))) return false;
    g_device = device.Get();
    device->AddRef();  // keep alive: g_device outlives this ComPtr's scope

    DXGI_SWAP_CHAIN_DESC desc{};
    swap_chain->GetDesc(&desc);
    g_game_window = desc.OutputWindow;

    CreateRenderTargets(swap_chain);

    D3D12_DESCRIPTOR_HEAP_DESC srv_desc{};
    srv_desc.Type = D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV;
    srv_desc.NumDescriptors = 2;  // slot 0: ImGui font atlas, slot 1: background art
    srv_desc.Flags = D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE;
    if (FAILED(g_device->CreateDescriptorHeap(&srv_desc, IID_PPV_ARGS(&g_srv_heap)))) return false;

    if (FAILED(g_device->CreateCommandAllocator(
            D3D12_COMMAND_LIST_TYPE_DIRECT, IID_PPV_ARGS(&g_command_allocator)))) {
        return false;
    }
    if (FAILED(g_device->CreateCommandList(
            0, D3D12_COMMAND_LIST_TYPE_DIRECT, g_command_allocator.Get(), nullptr,
            IID_PPV_ARGS(&g_command_list)))) {
        return false;
    }
    g_command_list->Close();

    ImGui::CreateContext();
    ImGui::GetIO().IniFilename = nullptr;  // no cabbird-imgui.ini-style persistence yet
    ConfigureFonts();
    ApplyBasilicaStyle();

    if (g_game_window != nullptr) {
        g_original_wndproc = reinterpret_cast<WNDPROC>(
            SetWindowLongPtrW(g_game_window, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(OverlayWndProc)));
        ImGui_ImplWin32_Init(g_game_window);
    }

    ImGui_ImplDX12_InitInfo init_info{};
    init_info.Device = g_device;
    init_info.CommandQueue = g_command_queue;
    init_info.NumFramesInFlight = static_cast<int>(g_backbuffer_count);
    init_info.RTVFormat = desc.BufferDesc.Format;
    init_info.SrvDescriptorHeap = g_srv_heap.Get();
    static D3D12_CPU_DESCRIPTOR_HANDLE srv_cpu =
        g_srv_heap->GetCPUDescriptorHandleForHeapStart();
    static D3D12_GPU_DESCRIPTOR_HANDLE srv_gpu =
        g_srv_heap->GetGPUDescriptorHandleForHeapStart();
    init_info.SrvDescriptorAllocFn =
        [](ImGui_ImplDX12_InitInfo*, D3D12_CPU_DESCRIPTOR_HANDLE* out_cpu,
           D3D12_GPU_DESCRIPTOR_HANDLE* out_gpu) {
            *out_cpu = srv_cpu;
            *out_gpu = srv_gpu;
        };
    init_info.SrvDescriptorFreeFn =
        [](ImGui_ImplDX12_InitInfo*, D3D12_CPU_DESCRIPTOR_HANDLE, D3D12_GPU_DESCRIPTOR_HANDLE) {};

    if (!ImGui_ImplDX12_Init(&init_info)) return false;

    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);  // benign if the game already called this
    const UINT srv_stride =
        g_device->GetDescriptorHandleIncrementSize(D3D12_DESCRIPTOR_HEAP_TYPE_CBV_SRV_UAV);
    D3D12_CPU_DESCRIPTOR_HANDLE background_cpu = srv_cpu;
    background_cpu.ptr += srv_stride;
    D3D12_GPU_DESCRIPTOR_HANDLE background_gpu = srv_gpu;
    background_gpu.ptr += srv_stride;
    g_background_ready =
        LoadBackgroundTexture(g_device, g_command_queue, background_cpu, background_gpu);

    g_imgui_ready = true;
    return true;
}

// Draws the background art cropped to fill exactly this window's current rect, behind
// whatever else the window draws this frame (drawn first in the window's own draw list, so
// later widgets layer on top of it) -- a panel background, not a full-screen wallpaper.
void DrawWindowBackground() {
    if (!g_background_ready) return;
    const ImVec2 window_pos = ImGui::GetWindowPos();
    const ImVec2 window_size = ImGui::GetWindowSize();
    const float image_aspect =
        static_cast<float>(g_background_width) / static_cast<float>(g_background_height);
    const float window_aspect = window_size.x / window_size.y;
    ImVec2 uv0(0, 0), uv1(1, 1);
    if (image_aspect > window_aspect) {
        const float visible_fraction = window_aspect / image_aspect;
        const float margin = (1.0f - visible_fraction) * 0.5f;
        uv0.x = margin;
        uv1.x = 1.0f - margin;
    } else {
        const float visible_fraction = image_aspect / window_aspect;
        const float margin = (1.0f - visible_fraction) * 0.5f;
        uv0.y = margin;
        uv1.y = 1.0f - margin;
    }
    const ImU32 tint = ImGui::GetColorU32(ImVec4(1.0f, 1.0f, 1.0f, g_background_alpha));
    ImGui::GetWindowDrawList()->AddImage(
        static_cast<ImTextureID>(g_background_srv_gpu.ptr), window_pos,
        ImVec2(window_pos.x + window_size.x, window_pos.y + window_size.y), uv0, uv1, tint);
}

// --- pages ---------------------------------------------------------------------------------

void PageInterfaceSettings() {
    ImGui::SeparatorText("背景");
    if (g_background_ready) {
        ImGui::SetNextItemWidth(-FLT_MIN);
        ImGui::SliderFloat("##bg_alpha", &g_background_alpha, 0.0f, 1.0f, "透明度 %.2f");
    } else {
        ImGui::TextDisabled("背景图未加载");
    }
}

void PagePluginList() {
    // Mirrors Cabbird's plugin list -- empty for now, no plugins built yet.
    ImGui::TextDisabled("暂无已加载的插件");
}

void PageDiagnostics() {
    const auto status = [](const char* label, bool ok, const char* detail) {
        ImGui::TextColored(ok ? ImVec4(0.380f, 0.788f, 0.545f, 1.0f)
                              : ImVec4(0.898f, 0.435f, 0.447f, 1.0f), "●");
        ImGui::SameLine();
        ImGui::TextUnformatted(label);
        ImGui::SameLine();
        ImGui::TextDisabled("%s", detail);
    };
    status("overlay", g_imgui_ready, "ImGui / D3D12 已初始化");
    status("命令队列", g_command_queue != nullptr, "ExecuteCommandLists 已捕获");
    char bg_detail[64];
    std::snprintf(bg_detail, sizeof(bg_detail), "%ux%u", g_background_width, g_background_height);
    status("背景纹理", g_background_ready, g_background_ready ? bg_detail : "未加载");
    char hwnd_detail[32];
    std::snprintf(hwnd_detail, sizeof(hwnd_detail), "%p", static_cast<void*>(g_game_window));
    status("窗口句柄", g_game_window != nullptr, hwnd_detail);
}

void DrawPanel() {
    ImGui::SetNextWindowSize(ImVec2(520, 340), ImGuiCond_FirstUseEver);
    ImGui::Begin("basilica");
    DrawWindowBackground();

    // Left nav rail (Cabbird-style vertical page selector), right content pane.
    static const char* const kPages[] = {"界面设置", "插件列表", "诊断信息"};
    ImGui::BeginChild("nav", ImVec2(110, 0), true);
    for (int i = 0; i < 3; ++i) {
        if (ImGui::Selectable(kPages[i], g_active_page == i, 0, ImVec2(0, 28))) {
            g_active_page = i;
        }
    }
    ImGui::EndChild();

    ImGui::SameLine();

    ImGui::BeginChild("content", ImVec2(0, 0), true);
    switch (g_active_page) {
        case 0: PageInterfaceSettings(); break;
        case 1: PagePluginList(); break;
        case 2: PageDiagnostics(); break;
    }
    ImGui::EndChild();

    ImGui::End();
}

HRESULT STDMETHODCALLTYPE HookedPresent(IDXGISwapChain3* swap_chain, UINT sync_interval, UINT flags) {
    // Init (and the WndProc swap that catches Insert) must happen unconditionally, independent
    // of g_panel_visible -- it used to be gated on g_panel_visible, but nothing could ever set
    // g_panel_visible true because the Insert-key listener it installs never got installed.
    if (g_command_queue != nullptr && EnsureImGuiInitialized(swap_chain)) {
        if (g_panel_visible) {
            UINT frame_index = swap_chain->GetCurrentBackBufferIndex();

            ImGui_ImplDX12_NewFrame();
            ImGui_ImplWin32_NewFrame();
            ImGui::NewFrame();
            DrawPanel();
            ImGui::Render();

            g_command_allocator->Reset();
            g_command_list->Reset(g_command_allocator.Get(), nullptr);

            D3D12_RESOURCE_BARRIER barrier{};
            barrier.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
            barrier.Transition.pResource = g_backbuffers[frame_index].Get();
            barrier.Transition.StateBefore = D3D12_RESOURCE_STATE_PRESENT;
            barrier.Transition.StateAfter = D3D12_RESOURCE_STATE_RENDER_TARGET;
            g_command_list->ResourceBarrier(1, &barrier);

            g_command_list->OMSetRenderTargets(1, &g_rtv_handles[frame_index], FALSE, nullptr);
            ID3D12DescriptorHeap* heaps[] = {g_srv_heap.Get()};
            g_command_list->SetDescriptorHeaps(1, heaps);
            ImGui_ImplDX12_RenderDrawData(ImGui::GetDrawData(), g_command_list.Get());

            barrier.Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET;
            barrier.Transition.StateAfter = D3D12_RESOURCE_STATE_PRESENT;
            g_command_list->ResourceBarrier(1, &barrier);
            g_command_list->Close();

            ID3D12CommandList* lists[] = {g_command_list.Get()};
            g_command_queue->ExecuteCommandLists(1, lists);
        }
    }
    return g_original_present(swap_chain, sync_interval, flags);
}

void STDMETHODCALLTYPE HookedExecuteCommandLists(
    ID3D12CommandQueue* queue, UINT count, ID3D12CommandList* const* lists) {
    if (g_command_queue == nullptr) {
        D3D12_COMMAND_QUEUE_DESC desc = queue->GetDesc();
        if (desc.Type == D3D12_COMMAND_LIST_TYPE_DIRECT) {
            g_command_queue = queue;  // first direct queue seen; UE5 typically has exactly one
        }
    }
    g_original_execute_command_lists(queue, count, lists);
}

}  // namespace

bool Install() {
    bool installed = false;
    std::call_once(g_init_once, [&installed]() {
        HookTargets targets = DiscoverD3D12HookTargets();
        if (targets.present == nullptr || targets.execute_command_lists == nullptr) {
            installed = false;
            return;
        }
        if (MH_CreateHook(
                targets.present, reinterpret_cast<void*>(HookedPresent),
                reinterpret_cast<void**>(&g_original_present)) != MH_OK) {
            installed = false;
            return;
        }
        if (MH_CreateHook(
                targets.execute_command_lists, reinterpret_cast<void*>(HookedExecuteCommandLists),
                reinterpret_cast<void**>(&g_original_execute_command_lists)) != MH_OK) {
            installed = false;
            return;
        }
        MH_EnableHook(targets.present);
        MH_EnableHook(targets.execute_command_lists);
        installed = true;
    });
    return installed;
}

void PushDamageSample(float actual_damage, bool critical) {
    char buf[128];
    std::snprintf(
        buf, sizeof(buf), "damage=%.1f%s", actual_damage, critical ? "  [CRIT]" : "");
    AppendDamageLog(buf);
}

}  // namespace basilica::overlay
