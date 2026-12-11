@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
cd /d "F:\JB_Testing\basilica\shim"
cl /LD /MD /EHsc /std:c++20 /I "F:\JB_Testing\basilica\tools\anomaly-include" manualmap_shim.cpp /Fe:manualmap_shim.dll
