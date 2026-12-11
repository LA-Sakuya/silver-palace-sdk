@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
cd /d "F:\JB_Testing\basilica\esp"
cl /LD /MD /EHsc /std:c++20 /utf-8 /Zc:threadSafeInit- ^
   /I "F:\JB_Testing\basilica\tools\anomaly-include" ^
   /I "F:\JB_Testing\basilica\esp" ^
   /I "F:\JB_Testing\basilica\esp\third_party\minhook\include" ^
   /I "F:\JB_Testing\basilica\esp\third_party\imgui" ^
   /I "F:\JB_Testing\basilica\esp\third_party\imgui\backends" ^
   damage_esp_shim.cpp ^
   overlay_render.cpp ^
   third_party\minhook\src\buffer.c ^
   third_party\minhook\src\hook.c ^
   third_party\minhook\src\trampoline.c ^
   third_party\minhook\src\hde\hde64.c ^
   third_party\imgui\imgui.cpp ^
   third_party\imgui\imgui_draw.cpp ^
   third_party\imgui\imgui_tables.cpp ^
   third_party\imgui\imgui_widgets.cpp ^
   third_party\imgui\backends\imgui_impl_win32.cpp ^
   third_party\imgui\backends\imgui_impl_dx12.cpp ^
   /Fe:damage_esp_shim.dll ^
   /link d3d12.lib dxgi.lib windowscodecs.lib ole32.lib
