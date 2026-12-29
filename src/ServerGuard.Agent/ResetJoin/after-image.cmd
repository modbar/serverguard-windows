@echo off
rem ServerGuard reset and join: run by Windows (in WinRE) after the new image is applied.
rem %TARGETOS% = the new Windows folder (e.g. C:\Windows), %TARGETOSDRIVE% = its drive. The kit stays in Recovery\OEM.
set KIT=%TARGETOSDRIVE%\Recovery\OEM\ServerGuard
set LOG=%KIT%\after-image.log
echo %DATE% %TIME% after-image start (TARGETOS=%TARGETOS%) >> "%LOG%"

if not exist "%TARGETOS%\Panther" mkdir "%TARGETOS%\Panther"
copy /y "%KIT%\unattend.xml" "%TARGETOS%\Panther\unattend.xml" >> "%LOG%" 2>&1

if not exist "%TARGETOS%\Setup\Scripts" mkdir "%TARGETOS%\Setup\Scripts"
copy /y "%KIT%\SetupComplete.cmd" "%TARGETOS%\Setup\Scripts\SetupComplete.cmd" >> "%LOG%" 2>&1

rem Same ZeroTier node ID (already approved) and same AnyDesk ID as before the reset.
if exist "%KIT%\identity\zerotier" (
  if not exist "%TARGETOSDRIVE%\ProgramData\ZeroTier\One" mkdir "%TARGETOSDRIVE%\ProgramData\ZeroTier\One"
  copy /y "%KIT%\identity\zerotier\identity.*" "%TARGETOSDRIVE%\ProgramData\ZeroTier\One\" >> "%LOG%" 2>&1
)
if exist "%KIT%\identity\anydesk" (
  if not exist "%TARGETOSDRIVE%\ProgramData\AnyDesk" mkdir "%TARGETOSDRIVE%\ProgramData\AnyDesk"
  copy /y "%KIT%\identity\anydesk\*.conf" "%TARGETOSDRIVE%\ProgramData\AnyDesk\" >> "%LOG%" 2>&1
)
echo %DATE% %TIME% after-image done >> "%LOG%"
exit /b 0
