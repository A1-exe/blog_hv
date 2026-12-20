@echo off
rem Sign and load the driver that sits next to this script, then run its controller.
rem   start_driver.cmd [--special-pool] --arm | --arm-full | --live | --info | --replay FILE
rem --special-pool makes Driver Verifier place each of the driver's pool blocks at the end
rem of a page, so an access past a block faults. It lasts until Windows restarts.
rem --replay keeps a driver that already runs, so addresses from --info stay valid.
rem Needs an administrator terminal and "bcdedit /set testsigning on".
setlocal
set "dir=%SystemRoot%\Temp\bloghv"
set "pool="
if /i "%~1"=="--special-pool" (
    set "pool=1"
    shift /1
)
if /i not "%~1"=="--replay" goto load
sc query BlogHvKFuzz 2>nul | find "RUNNING" >nul && goto run
:load
md "%dir%" 2>nul
copy /y "%~dp0*" "%dir%" >nul

rem In test-signing mode, Windows accepts a driver signed with any certificate.
powershell -NoProfile -Command "$name = 'CN=BlogHvTest'; $store = 'Cert:\LocalMachine\My'; $cert = Get-ChildItem $store | Where-Object Subject -eq $name | Select-Object -First 1; if (-not $cert) { $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $name -CertStoreLocation $store }; Set-AuthenticodeSignature '%dir%\bloghv_wkfuzz.sys' -Certificate $cert | Out-Null"

rem An older service may point to another copy of the driver.
sc delete BlogHvKFuzz >nul 2>nul
sc create BlogHvKFuzz type= kernel binPath= "%dir%\bloghv_wkfuzz.sys" >nul
sc start BlogHvKFuzz
if not defined pool goto run
rem /dif works from Windows 11 on, and only for a driver that already runs. The exit code
rem says nothing about a failure, but the output then holds an error status.
verifier /dif 1 /now /driver bloghv_wkfuzz.sys > "%dir%\verifier.txt"
type "%dir%\verifier.txt"
find "0xC0000" "%dir%\verifier.txt" >nul || goto run
echo TARGET_ERROR Driver Verifier refused to turn special pool on.
exit /b 1
:run
"%dir%\trigger_wkfuzz.exe" %1 %2
