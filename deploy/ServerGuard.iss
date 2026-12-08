; ServerGuard-Setup.exe — built by deploy\Build-Package.ps1 (Inno Setup 6)
;   ISCC /DAppVersion=0.1.0 /DSourceDir=<staging> /DOutputDir=<artifacts> ServerGuard.iss
;
; Silent install (automation / GPO):
;   ServerGuard-Setup-0.1.0.exe /VERYSILENT /SUPPRESSMSGBOXES /PORT=8443 /SUPERADMINS="CONTOSO\Domain Admins" [/CERT=<thumbprint>]

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef SourceDir
  #error SourceDir must be defined (folder containing app\ and the deploy scripts)
#endif
#ifndef OutputDir
  #define OutputDir "."
#endif

[Setup]
AppId={{6F1C2B9E-4E7A-4C1B-9B7D-2B5E8A3C9F10}
AppName=ServerGuard
AppVersion={#AppVersion}
AppVerName=ServerGuard {#AppVersion}
AppPublisher=ServerGuard
VersionInfoVersion={#AppVersion}
DefaultDirName={autopf}\ServerGuard
DefaultGroupName=ServerGuard
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir={#OutputDir}
OutputBaseFilename=ServerGuard-Setup-{#AppVersion}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ShowLanguageDialog=yes
UninstallDisplayName=ServerGuard
UninstallDisplayIcon={app}\ServerGuard.exe
SetupIconFile=assets\serverguard.ico
; A Windows Service, not a desktop app: we stop it ourselves in PrepareToInstall.
CloseApplications=no
SetupLogging=yes
#ifdef Sign
; Build-Package.ps1 passes the "sg" sign tool (deploy\Sign-ServerGuard.ps1); the uninstaller is signed too.
SignTool=sg
SignedUninstaller=yes
#endif

[Languages]
Name: "ar"; MessagesFile: "compiler:Languages\Arabic.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
ar.ConfigTitle=إعدادات ServerGuard
ar.ConfigSubtitle=المنفذ والصلاحيات وشهادة HTTPS
ar.ConfigDescription=اترك حقل المسؤولين فارغًا لاستخدام الافتراضي: Domain Admins + الحساب الحالي. اترك حقل الشهادة فارغًا لإنشاء شهادة ذاتية تلقائيًا.
ar.PortLabel=منفذ HTTPS:
ar.AdminsLabel=حسابات/مجموعات SuperAdmin (مفصولة بفاصلة، مثال: CONTOSO\Domain Admins):
ar.CertLabel=بصمة شهادة موجودة (اختياري):
ar.InvalidPort=رقم المنفذ يجب أن يكون بين 1 و 65535.
ar.Configuring=جارِ إعداد الخدمة والشهادة والجدار الناري...
ar.ConfigFailed=تم نسخ الملفات لكن فشل الإعداد (الكود %1).%n%nراجع السجل:%n%2
ar.HealthWarning=تم التثبيت لكن الخدمة لم تستجب بعد.%n%nراجع Event Viewer > Application (المصدر: ServerGuard) والسجل:%n%1
ar.OpenDashboard=فتح لوحة التحكم
ar.DashboardShortcut=لوحة تحكم ServerGuard
ar.InstallLog=سجل التثبيت
ar.Doctor=فحص حالة ServerGuard (Doctor)
ar.LogsFolder=سجلات ServerGuard
en.ConfigTitle=ServerGuard settings
en.ConfigSubtitle=Port, administrators and HTTPS certificate
en.ConfigDescription=Leave administrators empty to use the default: Domain Admins + the current account. Leave the certificate empty to create a self-signed one automatically.
en.PortLabel=HTTPS port:
en.AdminsLabel=SuperAdmin accounts/groups (comma separated, e.g. CONTOSO\Domain Admins):
en.CertLabel=Existing certificate thumbprint (optional):
en.InvalidPort=The port must be between 1 and 65535.
en.Configuring=Configuring service, certificate and firewall...
en.ConfigFailed=Files were copied but configuration failed (code %1).%n%nSee the log:%n%2
en.HealthWarning=Installed, but the service is not answering yet.%n%nCheck Event Viewer > Application (source: ServerGuard) and the log:%n%1
en.OpenDashboard=Open the dashboard
en.DashboardShortcut=ServerGuard Dashboard
en.InstallLog=Installation log
en.Doctor=ServerGuard health check (Doctor)
en.LogsFolder=ServerGuard logs

[Files]
Source: "{#SourceDir}\app\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#SourceDir}\Install-ServerGuard.ps1"; DestDir: "{app}\setup"; Flags: ignoreversion
Source: "{#SourceDir}\Uninstall-ServerGuard.ps1"; DestDir: "{app}\setup"; Flags: ignoreversion
Source: "{#SourceDir}\INSTALL.md"; DestDir: "{app}\setup"; Flags: ignoreversion

[InstallDelete]
; 0.4.0/0.5.0 packages accidentally shipped local development test data (unused by the program): remove it.
Type: filesandordirs; Name: "{app}\artifacts"
; Upgrade from 0.1.x (multi-file layout, ServerGuard.Api.exe) to the single ServerGuard.exe.
; wwwroot is always replaced so old hashed JS bundles don't pile up.
Type: files; Name: "{app}\*.dll"
Type: files; Name: "{app}\ServerGuard.Api.*"
Type: files; Name: "{app}\*.pdb"
Type: files; Name: "{app}\web.config"
Type: filesandordirs; Name: "{app}\runtimes"
Type: filesandordirs; Name: "{app}\ref"
Type: filesandordirs; Name: "{app}\wwwroot"
Type: filesandordirs; Name: "{app}\cs"
Type: filesandordirs; Name: "{app}\de"
Type: filesandordirs; Name: "{app}\es"
Type: filesandordirs; Name: "{app}\fr"
Type: filesandordirs; Name: "{app}\it"
Type: filesandordirs; Name: "{app}\ja"
Type: filesandordirs; Name: "{app}\ko"
Type: filesandordirs; Name: "{app}\pl"
Type: filesandordirs; Name: "{app}\pt-BR"
Type: filesandordirs; Name: "{app}\ru"
Type: filesandordirs; Name: "{app}\tr"
Type: filesandordirs; Name: "{app}\zh-Hans"
Type: filesandordirs; Name: "{app}\zh-Hant"
; Old unpacked runtime of a previous version
Type: filesandordirs; Name: "{commonappdata}\ServerGuard\runtime"

[INI]
Filename: "{group}\{cm:DashboardShortcut}.url"; Section: "InternetShortcut"; Key: "URL"; String: "https://localhost:{code:GetPort}/"

[Icons]
Name: "{group}\{cm:Doctor}"; Filename: "{sys}\cmd.exe"; Parameters: "/k ""{app}\ServerGuard.exe"" doctor"; IconFilename: "{app}\ServerGuard.exe"
Name: "{group}\{cm:LogsFolder}"; Filename: "{commonappdata}\ServerGuard\logs"
Name: "{group}\{cm:InstallLog}"; Filename: "{win}\notepad.exe"; Parameters: """{app}\setup\install.log"""
Name: "{group}\{cm:UninstallProgram,ServerGuard}"; Filename: "{uninstallexe}"

[Run]
Filename: "https://localhost:{code:GetPort}/"; Description: "{cm:OpenDashboard}"; Flags: shellexec postinstall nowait skipifsilent

[UninstallRun]
; Stops and removes the service + firewall rule. Keeps C:\ProgramData\ServerGuard (vault keys, audit log, MFA) and the certificate.
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; \
  Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\setup\Uninstall-ServerGuard.ps1"" -KeepFiles -InstallDir ""{app}"""; \
  Flags: runhidden waituntilterminated; RunOnceId: "RemoveServerGuardService"

[UninstallDelete]
Type: files; Name: "{app}\appsettings.Production.json"
Type: files; Name: "{app}\setup\install.log"
Type: files; Name: "{group}\{cm:DashboardShortcut}.url"
Type: dirifempty; Name: "{app}\setup"
Type: dirifempty; Name: "{app}"

[Code]
var
  ConfigPage: TInputQueryWizardPage;

function PowerShellExe: String;
begin
  Result := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
end;

{ Command-line parameter wins, then the value from the previous install, then the default. }
function Pick(const ParamName, PrevKey, Default: String): String;
begin
  Result := ExpandConstant('{param:' + ParamName + '|}');
  if Result = '' then
    Result := GetPreviousData(PrevKey, Default);
end;

{ Strip characters that could break the PowerShell command line. }
function Clean(const S: String): String;
begin
  Result := Trim(S);
  StringChangeEx(Result, '"', '', True);
end;

procedure InitializeWizard;
begin
  ConfigPage := CreateInputQueryPage(wpSelectDir,
    CustomMessage('ConfigTitle'), CustomMessage('ConfigSubtitle'), CustomMessage('ConfigDescription'));
  ConfigPage.Add(CustomMessage('PortLabel'), False);
  ConfigPage.Add(CustomMessage('AdminsLabel'), False);
  ConfigPage.Add(CustomMessage('CertLabel'), False);
  ConfigPage.Values[0] := Pick('PORT', 'Port', '8443');
  ConfigPage.Values[1] := Pick('SUPERADMINS', 'SuperAdmins', '');
  ConfigPage.Values[2] := Pick('CERT', 'CertThumbprint', '');
end;

procedure RegisterPreviousData(PreviousDataKey: Integer);
begin
  SetPreviousData(PreviousDataKey, 'Port', ConfigPage.Values[0]);
  SetPreviousData(PreviousDataKey, 'SuperAdmins', ConfigPage.Values[1]);
  SetPreviousData(PreviousDataKey, 'CertThumbprint', ConfigPage.Values[2]);
end;

function GetPort(Param: String): String;
var
  P: Integer;
begin
  P := StrToIntDef(Trim(ConfigPage.Values[0]), 0);
  if (P < 1) or (P > 65535) then
    P := 8443;
  Result := IntToStr(P);
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  P: Integer;
begin
  Result := True;
  if CurPageID = ConfigPage.ID then
  begin
    P := StrToIntDef(Trim(ConfigPage.Values[0]), 0);
    if (P < 1) or (P > 65535) then
    begin
      MsgBox(CustomMessage('InvalidPort'), mbError, MB_OK);
      Result := False;
    end;
  end;
end;

{ Upgrade: stop the running service so its files can be replaced. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  RC: Integer;
begin
  Result := '';
  Exec(PowerShellExe,
    '-NoProfile -Command "$s = Get-Service ServerGuard -ErrorAction SilentlyContinue; ' +
    'if ($s -and $s.Status -ne ''Stopped'') { Stop-Service ServerGuard -Force; $s.WaitForStatus(''Stopped'', [TimeSpan]::FromSeconds(60)) }"',
    '', SW_HIDE, ewWaitUntilTerminated, RC);
end;

{ After files are copied: certificate, config, service, firewall, health check. }
procedure CurStepChanged(CurStep: TSetupStep);
var
  RC: Integer;
  Params, LogFile: String;
begin
  if CurStep <> ssPostInstall then
    Exit;

  LogFile := ExpandConstant('{app}\setup\install.log');
  Params := '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\setup\Install-ServerGuard.ps1') + '"' +
            ' -NoCopy -InstallDir "' + ExpandConstant('{app}') + '"' +
            ' -Port ' + GetPort('') +
            ' -LogPath "' + LogFile + '"';
  if Clean(ConfigPage.Values[1]) <> '' then
    Params := Params + ' -SuperAdmins "' + Clean(ConfigPage.Values[1]) + '"';
  if Clean(ConfigPage.Values[2]) <> '' then
    Params := Params + ' -CertThumbprint "' + Clean(ConfigPage.Values[2]) + '"';

  WizardForm.StatusLabel.Caption := CustomMessage('Configuring');
  Log('Running: powershell ' + Params);
  if not Exec(PowerShellExe, Params, '', SW_HIDE, ewWaitUntilTerminated, RC) then
    RC := -1;
  Log('Install-ServerGuard.ps1 exit code: ' + IntToStr(RC));

  if RC = 3 then
    SuppressibleMsgBox(FmtMessage(CustomMessage('HealthWarning'), [LogFile]), mbInformation, MB_OK, IDOK)
  else if RC <> 0 then
    SuppressibleMsgBox(FmtMessage(CustomMessage('ConfigFailed'), [IntToStr(RC), LogFile]), mbError, MB_OK, IDOK);
end;
