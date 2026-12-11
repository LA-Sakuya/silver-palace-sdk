// language: C++17, file: overlay_render.h, runtime: Windows 11 x64, target: Silver Palace (D3D12)
#pragma once

namespace basilica::overlay {

// Installs the DXGI Present / ID3D12CommandQueue::ExecuteCommandLists hooks and brings up
// an ImGui panel toggled with Insert. Safe to call once from AnomalyStart; returns false
// (and leaves nothing hooked) if a D3D12 device/swapchain/command-queue vtable probe fails.
bool Install();

// Call from the damage hook whenever a new hit is recorded, so the panel has something to
// show without the panel code reaching into damage_esp_shim's internals directly.
void PushDamageSample(float actual_damage, bool critical);

}  // namespace basilica::overlay
