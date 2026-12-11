@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
cd /d "F:\JB_Testing\basilica\esp"
cl /LD /MD /EHsc /std:c++20 ^
   /I "F:\JB_Testing\basilica\tools\anomaly-include" ^
   /I "F:\JB_Testing\basilica\esp" ^
   /I "F:\JB_Testing\basilica\esp\third_party\minhook\include" ^
   damage_esp_shim.cpp ^
   third_party\minhook\src\buffer.c ^
   third_party\minhook\src\hook.c ^
   third_party\minhook\src\trampoline.c ^
   third_party\minhook\src\hde\hde64.c ^
   /Fe:damage_esp_shim.dll
