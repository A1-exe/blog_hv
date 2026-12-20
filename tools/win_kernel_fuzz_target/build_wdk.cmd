@echo off
REM Native Windows 11 WDK build script (run from an x64 Native Tools / WDK Command Prompt).
setlocal

ml64 /nologo /c vmmcall_msvc.asm
if errorlevel 1 exit /b 1

cl /nologo /O2 /W4 /kernel /GS- /D_AMD64_ /I.. /I"%WindowsSdkDir%Include\%WindowsSDKVersion%km" /c bloghv_wkfuzz.c
if errorlevel 1 exit /b 1

link /nologo /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /INTEGRITYCHECK ^
     /LIBPATH:"%WindowsSdkDir%Lib\%WindowsSDKVersion%km\x64" ^
     bloghv_wkfuzz.obj vmmcall_msvc.obj ntoskrnl.lib hal.lib /OUT:bloghv_wkfuzz.sys
if errorlevel 1 exit /b 1

cl /nologo /O2 /W4 trigger_wkfuzz.c /Fe:trigger_wkfuzz.exe
if errorlevel 1 exit /b 1

echo Built bloghv_wkfuzz.sys and trigger_wkfuzz.exe.
echo For test-signing on a Windows 11 VM:
echo   bcdedit /set testsigning on
echo   powershell -Command "$c=New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=BlogHvTest' -CertStoreLocation Cert:\LocalMachine\My; Export-Certificate -Cert $c -FilePath bloghv.cer; Import-Certificate -FilePath bloghv.cer -CertStoreLocation Cert:\LocalMachine\Root; Import-Certificate -FilePath bloghv.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher; Set-AuthenticodeSignature -FilePath .\bloghv_wkfuzz.sys -Certificate $c"
echo   sc create BlogHvKFuzz type= kernel binPath= "%CD%\bloghv_wkfuzz.sys"
echo   sc start BlogHvKFuzz
echo   trigger_wkfuzz.exe --arm
