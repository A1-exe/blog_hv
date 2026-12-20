@echo off
rem Run win_fuzz_target.exe from this script's directory.
rem   start_target.cmd [--page-heap] [--replay FILE]
rem --page-heap makes Windows place each heap block of the program at the end of a page, so
rem an access past the block faults. It needs an administrator terminal, and it applies to
rem every later start of the program until someone deletes the registry key.
setlocal
set "key=HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\win_fuzz_target.exe"
if /i not "%~1"=="--page-heap" goto run
shift /1
reg add "%key%" /v GlobalFlag /t REG_DWORD /d 0x02000000 /f >nul || goto failed
reg add "%key%" /v PageHeapFlags /t REG_DWORD /d 3 /f >nul || goto failed
:run
"%~dp0win_fuzz_target.exe" %1 %2
rem The exit code is all that __fastfail leaves behind.
if /i "%~1"=="--replay" echo REPLAY_EXIT %errorlevel%
exit /b
:failed
echo TARGET_ERROR cannot turn page heap on. Run this as administrator.
