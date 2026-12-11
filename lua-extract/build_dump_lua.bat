@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
cd /d "F:\JB_Testing\basilica\lua-extract"
cl /LD /MD /EHsc /std:c++20 /utf-8 /Zc:threadSafeInit- ^
   /I "F:\JB_Testing\basilica\esp\third_party\minhook\include" ^
   dump_lua_shim.cpp ^
   "F:\JB_Testing\basilica\esp\third_party\minhook\src\buffer.c" ^
   "F:\JB_Testing\basilica\esp\third_party\minhook\src\hook.c" ^
   "F:\JB_Testing\basilica\esp\third_party\minhook\src\trampoline.c" ^
   "F:\JB_Testing\basilica\esp\third_party\minhook\src\hde\hde64.c" ^
   /Fe:dump_lua_shim.dll ^
   /link user32.lib
