@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
cd /d "F:\JB_Testing\basilica\netcap"
cl /c /MD /EHsc /std:c17 /I "minhook\include" /I "minhook\src" minhook\src\buffer.c minhook\src\hook.c minhook\src\trampoline.c minhook\src\hde\hde64.c
cl /LD /MD /EHsc /std:c++20 /I "minhook\include" /I "..\tools\anomaly-include" netcap_shim.cpp buffer.obj hook.obj trampoline.obj hde64.obj user32.lib /Fe:netcap_shim.dll
