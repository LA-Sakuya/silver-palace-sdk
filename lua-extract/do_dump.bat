@echo off
rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 7980 F:\JB_Testing\basilica\lua-extract\shipping_live.dmp full > F:\JB_Testing\basilica\lua-extract\live_dump.log 2>&1
echo DONE %ERRORLEVEL% >> F:\JB_Testing\basilica\lua-extract\live_dump.log
