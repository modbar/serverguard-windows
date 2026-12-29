@echo off
rem ServerGuard WinPE start: find the SGIMAGE partition the agent prepared and run its per-job install script.
wpeinit
set SG=
for %%L in (C D E F G H I J K L M N O P Q R S T U V W X Y Z) do (
  if not defined SG if exist %%L:\sg-job.txt if exist %%L:\sg-install.cmd set SG=%%L:
)
if defined SG goto found
echo ServerGuard: no install job on this PC; restarting into Windows.
wpeutil reboot
goto :eof
:found
call %SG%\sg-install.cmd
