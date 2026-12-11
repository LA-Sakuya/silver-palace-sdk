@echo off
"D:\Tools\ProcDump\procdump64.exe" -ma -accepteula 7980 "F:\JB_Testing\basilica\lua-extract\shipping_live.dmp" > "F:\JB_Testing\basilica\lua-extract\procdump.log" 2>&1
echo DONE %ERRORLEVEL% >> "F:\JB_Testing\basilica\lua-extract\procdump.log"
