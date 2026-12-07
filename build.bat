@echo off
if not exist msvcp60_orig.dll (
    echo [Error] Please copy the original 32-bit msvcp60.dll here and rename it to msvcp60_orig.dll first!
    pause
    exit /b 1
)
dumpbin /exports msvcp60_orig.dll > exports.txt
powershell -ExecutionPolicy Bypass -File gen.ps1
cl /nologo /O2 /GS- /LD msvcp60.cpp /link /NODEFAULTLIB /ENTRY:DllMain /SUBSYSTEM:WINDOWS,5.01 kernel32.lib /OUT:msvcp60.dll
echo [Success] msvcp60.dll built successfully!
pause
