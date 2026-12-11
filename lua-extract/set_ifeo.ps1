New-Item -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\SilverPalaceClient-Win64-Shipping.exe' -Force | Out-Null
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\SilverPalaceClient-Win64-Shipping.exe' -Name 'Debugger' -Value '"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe" -cf "F:\JB_Testing\basilica\lua-extract\cdb_init.txt"'
Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\SilverPalaceClient-Win64-Shipping.exe'
