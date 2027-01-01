; Installer für OpenSentinel. Gebaut wird er mit scripts/Build-Installer.ps1, das Version und Quellordner übergibt.
; Begründungen: docs/Decisions.md, Abschnitt 14.

#ifndef AppVersion
  #error AppVersion fehlt, bitte scripts/Build-Installer.ps1 verwenden
#endif
#ifndef SourceDir
  #error SourceDir fehlt, bitte scripts/Build-Installer.ps1 verwenden
#endif

#define AppGuid "6B0F2C1E-6C0B-4B0B-9C57-2F7C1D6E4A90"

[Setup]
AppId={{{#AppGuid}}
AppName=OpenSentinel
AppVersion={#AppVersion}
AppPublisher=OpenSentinel contributors
AppPublisherURL=https://github.com/f0x-user/OpenSentinel
VersionInfoVersion={#AppVersion}
MinVersion=10.0.14393
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
PrivilegesRequired=admin
; Der Ort ist fest: Nur dort können normale Benutzer die Dateien des Dienstes nicht austauschen.
DefaultDirName={commonpf}\OpenSentinel
DisableDirPage=yes
UsePreviousAppDir=no
DisableProgramGroupPage=yes
AlwaysShowDirOnReadyPage=yes
CloseApplications=force
RestartApplications=no
UsePreviousTasks=no
LicenseFile={#SourceDir}\LICENSE.txt
WizardStyle=modern
SetupIconFile=..\src\OpenSentinel.UI\Assets\OpenSentinel.ico
UninstallDisplayIcon={app}\UI\OpenSentinel.UI.exe
UninstallDisplayName=OpenSentinel
Compression=lzma2/max
SolidCompression=yes
OutputBaseFilename=OpenSentinel-{#AppVersion}-setup

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "de"; MessagesFile: "compiler:Languages\German.isl"

[CustomMessages]
en.AutostartTask=Start the OpenSentinel window with Windows (in the notification area)
de.AutostartTask=Oberfläche mit Windows starten (im Infobereich)
en.StartInterface=Open OpenSentinel
de.StartInterface=OpenSentinel öffnen
en.ServiceDescription=Monitors programs on this computer and reports suspicious behavior. Keeps all data on this computer.
de.ServiceDescription=Überwacht Programme auf diesem Computer und meldet verdächtiges Verhalten. Alle Daten bleiben auf diesem Computer.
en.FixedFolder=OpenSentinel can only be installed in "%1". Other folders could be changed by programs without administrator rights.
de.FixedFolder=OpenSentinel lässt sich nur in „%1“ installieren. Andere Ordner könnten Programme ohne Administratorrechte ändern.
en.NewerInstalled=A newer version of OpenSentinel (%1) is already installed. An older version cannot read its data.
de.NewerInstalled=Eine neuere Version von OpenSentinel (%1) ist bereits installiert. Eine ältere kann deren Daten nicht lesen.
en.StopFailed=The OpenSentinel service could not be stopped. Nothing was changed. Please restart Windows and try again.
de.StopFailed=Der Dienst OpenSentinel ließ sich nicht anhalten. Es wurde nichts geändert. Bitte starten Sie Windows neu und versuchen Sie es erneut.
en.NoCancel=The update can no longer be canceled, because files have already been replaced.
de.NoCancel=Die Aktualisierung lässt sich nicht mehr abbrechen, weil schon Dateien ersetzt wurden.
en.ReadyAccount=Account that may view the data:
de.ReadyAccount=Konto, das die Daten ansehen darf:
en.ReadyAccountNone=not found, please enter it later (see Installation.md)
de.ReadyAccountNone=nicht gefunden, bitte später eintragen (siehe Installation.md)
en.ReadyUpdate=Settings and stored data are kept.
de.ReadyUpdate=Einstellungen und gespeicherte Daten bleiben erhalten.
en.ReadyNpcap=Optional packet capture:%n      needs Npcap, which you install yourself. Everything else works without it.
de.ReadyNpcap=Optionaler Paketmitschnitt:%n      braucht Npcap, das Sie selbst installieren. Alles andere läuft ohne.
en.ConfigureFailed=The account for the OpenSentinel window could not be entered (code %1). Monitoring works, but the window will not show any data. See Installation.md.
de.ConfigureFailed=Das Konto für die Oberfläche ließ sich nicht eintragen (Code %1). Die Überwachung läuft, aber die Oberfläche zeigt keine Daten. Siehe Installation.md.
en.ServiceFailed=The OpenSentinel service could not be set up or started (%1, code %2). Run this installer again or see the Windows event log.
de.ServiceFailed=Der Dienst OpenSentinel ließ sich nicht einrichten oder starten (%1, Code %2). Starten Sie diesen Installer erneut oder sehen Sie im Windows-Ereignisprotokoll nach.
en.DeleteData=Also delete the stored data and settings?%n%nThis includes the history, all alerts and the archives. It cannot be undone. If you choose "No", a later installation will use them again.
de.DeleteData=Auch die gespeicherten Daten und Einstellungen löschen?%n%nDazu gehören der Verlauf, alle Warnungen und die Archive. Das lässt sich nicht rückgängig machen. Bei „Nein“ übernimmt eine spätere Installation sie wieder.
en.RemoveIncomplete=Some parts could not be removed (code %1). Details are in the log if the uninstaller is started with /LOG.
de.RemoveIncomplete=Einige Teile ließen sich nicht entfernen (Code %1). Einzelheiten stehen im Protokoll, wenn die Deinstallation mit /LOG gestartet wird.

[Tasks]
Name: "autostart"; Description: "{cm:AutostartTask}"; Check: not IsUpdate

[InstallDelete]
; Alte Programmdateien zuerst entfernen, damit sich nie zwei Versionen mischen. opensentinel.json bleibt.
Type: files; Name: "{app}\Service\*.dll"
Type: files; Name: "{app}\Service\*.exe"
; Halb kopierte Dateien, wenn eine Installation hart abgebrochen wurde.
Type: files; Name: "{app}\Service\*.tmp"
Type: files; Name: "{app}\*.tmp"
Type: filesandordirs; Name: "{app}\Service\de"
Type: filesandordirs; Name: "{app}\Service\en"
Type: filesandordirs; Name: "{app}\UI"
Type: filesandordirs; Name: "{app}\licenses"

[UninstallDelete]
Type: files; Name: "{app}\Service\*.tmp"
; Nach „Daten behalten“ und erneuter Installation hat Inno Setup diese Ordner nicht selbst angelegt und ließe sie stehen.
Type: dirifempty; Name: "{app}\Service"
Type: dirifempty; Name: "{app}"

[Files]
Source: "{#SourceDir}\Service\*"; DestDir: "{app}\Service"; Excludes: "opensentinel.json"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#SourceDir}\Service\opensentinel.json"; DestDir: "{app}\Service"; Flags: onlyifdoesntexist uninsneveruninstall
Source: "{#SourceDir}\UI\*"; DestDir: "{app}\UI"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#SourceDir}\licenses\*"; DestDir: "{app}\licenses"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#SourceDir}\LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
; Dieselbe Kennung setzt die Oberfläche beim Start; Windows nennt so den richtigen Absender der Hinweise.
Name: "{commonprograms}\OpenSentinel"; Filename: "{app}\UI\OpenSentinel.UI.exe"; AppUserModelID: "OpenSentinel.UI"

[Registry]
; Die Meldungsdatei gehört zu Windows: Eine eigene hielte die Ereignisanzeige offen und störte Update und Deinstallation.
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\EventLog\Application\OpenSentinel"; ValueType: expandsz; ValueName: "EventMessageFile"; ValueData: "%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\EventLog\Application\OpenSentinel"; ValueType: dword; ValueName: "TypesSupported"; ValueData: "7"

[Run]
Filename: "{app}\UI\OpenSentinel.UI.exe"; Description: "{cm:StartInterface}"; Flags: postinstall nowait skipifsilent runasoriginaluser

[Code]
const
  ServiceName = 'OpenSentinel';
  UninstallKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{{#AppGuid}}_is1';

  SC_MANAGER_CONNECT = 1;
  SERVICE_QUERY_STATUS = 4;
  SERVICE_START = $10;
  SERVICE_STOP = $20;
  SERVICE_CONTROL_STOP = 1;
  SERVICE_STOPPED = 1;
  StopTimeoutSeconds = 90;

  WTS_CURRENT_SESSION = $FFFFFFFF;
  WTSUserName = 5;
  WTSDomainName = 7;

type
  TServiceStatus = record
    ServiceType: DWORD;
    CurrentState: DWORD;
    ControlsAccepted: DWORD;
    Win32ExitCode: DWORD;
    ServiceSpecificExitCode: DWORD;
    CheckPoint: DWORD;
    WaitHint: DWORD;
  end;

var
  ServiceWasStopped: Boolean;
  InstallFinished: Boolean;
  InstallFailed: Boolean;

// Zeiger und Handles passen in 32 Bit: Setup und Deinstallation sind 32-Bit-Programme.
function OpenSCManager(Machine, Database: String; Access: DWORD): THandle;
  external 'OpenSCManagerW@advapi32.dll stdcall';
function OpenService(Manager: THandle; Name: String; Access: DWORD): THandle;
  external 'OpenServiceW@advapi32.dll stdcall';
function CloseServiceHandle(Handle: THandle): Boolean;
  external 'CloseServiceHandle@advapi32.dll stdcall';
function ControlService(Service: THandle; Control: DWORD; var Status: TServiceStatus): Boolean;
  external 'ControlService@advapi32.dll stdcall';
function QueryServiceStatus(Service: THandle; var Status: TServiceStatus): Boolean;
  external 'QueryServiceStatus@advapi32.dll stdcall';
function StartService(Service: THandle; Count: DWORD; Arguments: DWORD): Boolean;
  external 'StartServiceW@advapi32.dll stdcall';

function WTSQuerySessionInformation(Server: THandle; Session: DWORD; Info: Integer; var Buffer: DWORD; var Bytes: DWORD): Boolean;
  external 'WTSQuerySessionInformationW@wtsapi32.dll stdcall setuponly';
procedure WTSFreeMemory(Buffer: DWORD);
  external 'WTSFreeMemory@wtsapi32.dll stdcall setuponly';
function CopyText(Target: String; Source: DWORD; Size: Integer): DWORD;
  external 'lstrcpynW@kernel32.dll stdcall setuponly';

function IsUpdate: Boolean;
begin
  Result := RegKeyExists(HKLM64, UninstallKey);
end;

function OpenOwnService(Access: DWORD): THandle;
var
  Manager: THandle;
begin
  Result := 0;
  Manager := OpenSCManager('', '', SC_MANAGER_CONNECT);
  if Manager <> 0 then
  begin
    Result := OpenService(Manager, ServiceName, Access);
    CloseServiceHandle(Manager);
  end;
end;

function ServiceExists: Boolean;
var
  Service: THandle;
begin
  Service := OpenOwnService(SERVICE_QUERY_STATUS);
  Result := Service <> 0;
  if Result then
    CloseServiceHandle(Service);
end;

{ True, wenn der Dienst danach steht oder gar nicht vorhanden ist. }
function StopOwnService: Boolean;
var
  Service: THandle;
  Status: TServiceStatus;
  I: Integer;
begin
  Result := True;
  Service := OpenOwnService(SERVICE_QUERY_STATUS or SERVICE_STOP);
  if Service = 0 then
  begin
    Result := not ServiceExists;
    exit;
  end;

  try
    if QueryServiceStatus(Service, Status) and (Status.CurrentState = SERVICE_STOPPED) then
      exit;

    ControlService(Service, SERVICE_CONTROL_STOP, Status);
    for I := 1 to StopTimeoutSeconds * 4 do
    begin
      if QueryServiceStatus(Service, Status) and (Status.CurrentState = SERVICE_STOPPED) then
      begin
        ServiceWasStopped := True;
        // Gemeldet wird das Ende kurz bevor der Prozess seine Dateien freigibt.
        Sleep(1000);
        exit;
      end;
      Sleep(250);
    end;
    Result := False;
  finally
    CloseServiceHandle(Service);
  end;
end;

procedure StartOwnService;
var
  Service: THandle;
begin
  Service := OpenOwnService(SERVICE_START);
  if Service <> 0 then
  begin
    StartService(Service, 0, 0);
    CloseServiceHandle(Service);
  end;
end;

function SessionText(Info: Integer): String;
var
  Buffer, Bytes: DWORD;
begin
  Result := '';
  if WTSQuerySessionInformation(0, WTS_CURRENT_SESSION, Info, Buffer, Bytes) then
  begin
    SetLength(Result, 512);
    CopyText(Result, Buffer, 512);
    WTSFreeMemory(Buffer);
    Result := Copy(Result, 1, Pos(#0, Result) - 1);
  end;
end;

function InitializeSetup: Boolean;
var
  Installed: String;
  InstalledVersion, OwnVersion: Int64;
begin
  Result := True;
  if RegQueryStringValue(HKLM64, UninstallKey, 'DisplayVersion', Installed)
    and StrToVersion(Installed, InstalledVersion) and StrToVersion('{#AppVersion}', OwnVersion)
    and (ComparePackedVersion(InstalledVersion, OwnVersion) > 0) then
  begin
    SuppressibleMsgBox(FmtMessage(CustomMessage('NewerInstalled'), [Installed]), mbError, MB_OK, IDOK);
    Result := False;
  end;
end;

function UpdateReadyMemo(Space, NewLine, MemoUserInfoInfo, MemoDirInfo, MemoTypeInfo, MemoComponentsInfo, MemoGroupInfo, MemoTasksInfo: String): String;
var
  User: String;
begin
  Result := MemoDirInfo + NewLine + NewLine;
  if IsUpdate then
    Result := Result + CustomMessage('ReadyUpdate')
  else
  begin
    // Wer angemeldet ist, nicht wer die Abfrage nach Administratorrechten bestätigt hat.
    User := SessionText(WTSUserName);
    if User = '' then
      User := CustomMessage('ReadyAccountNone')
    else
      User := SessionText(WTSDomainName) + '\' + User;
    Result := Result + CustomMessage('ReadyAccount') + NewLine + Space + User;
  end;

  if MemoTasksInfo <> '' then
    Result := Result + NewLine + NewLine + MemoTasksInfo;
  Result := Result + NewLine + NewLine + CustomMessage('ReadyNpcap');
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Folder: String;
begin
  Result := '';
  Folder := ExpandConstant('{commonpf}\OpenSentinel');
  if CompareText(ExpandConstant('{app}'), Folder) <> 0 then
    Result := FmtMessage(CustomMessage('FixedFolder'), [Folder])
  else if not StopOwnService then
    Result := CustomMessage('StopFailed');
end;

procedure CancelButtonClick(CurPageID: Integer; var Cancel, Confirm: Boolean);
begin
  // Inno Setup stellt ersetzte Dateien nicht wieder her; eine Neuinstallation nimmt es sauber zurück.
  if (CurPageID = wpInstalling) and IsUpdate then
  begin
    Cancel := False;
    SuppressibleMsgBox(CustomMessage('NoCancel'), mbInformation, MB_OK, IDOK);
  end;
end;

function Run(FileName, Parameters: String): Integer;
begin
  if not Exec(FileName, Parameters, '', SW_HIDE, ewWaitUntilTerminated, Result) then
    Log('Nicht gestartet: ' + FileName);
  Log(FileName + ' ' + Parameters + ' -> ' + IntToStr(Result));
end;

procedure ServiceCommand(Parameters: String);
var
  Code: Integer;
begin
  if InstallFailed then
    exit;

  Code := Run(ExpandConstant('{sys}\sc.exe'), Parameters);
  if Code <> 0 then
  begin
    InstallFailed := True;
    SuppressibleMsgBox(FmtMessage(CustomMessage('ServiceFailed'), ['sc ' + Copy(Parameters, 1, Pos(' ', Parameters) - 1), IntToStr(Code)]), mbError, MB_OK, IDOK);
  end;
end;

procedure SetUpService;
var
  Parameters, Verb: String;
  Code: Integer;
begin
  Parameters := 'setup configure';
  if WizardIsTaskSelected('autostart') then
    Parameters := Parameters + ' --autostart';
  Code := Run(ExpandConstant('{app}\Service\OpenSentinel.Service.exe'), Parameters);
  if Code <> 0 then
    SuppressibleMsgBox(FmtMessage(CustomMessage('ConfigureFailed'), [IntToStr(Code)]), mbError, MB_OK, IDOK);

  if ServiceExists then
    Verb := 'config'
  else
    Verb := 'create';
  // Der Pfad steht in Anführungszeichen; sonst könnte Windows auch „C:\Program.exe“ starten.
  ServiceCommand(Verb + ' OpenSentinel binPath= "\"' + ExpandConstant('{app}\Service\OpenSentinel.Service.exe')
    + '\"" start= auto obj= LocalSystem DisplayName= "OpenSentinel"');
  ServiceCommand('description OpenSentinel "' + CustomMessage('ServiceDescription') + '"');
  ServiceCommand('failure OpenSentinel reset= 86400 actions= restart/5000/restart/30000/restart/60000');
  ServiceCommand('failureflag OpenSentinel 1');
  ServiceCommand('start OpenSentinel');
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    SetUpService;
    InstallFinished := True;
  end;
end;

function GetCustomSetupExitCode: Integer;
begin
  Result := 0;
  if InstallFailed then
    Result := 100;
end;

procedure DeinitializeSetup;
begin
  // Abgebrochen, nachdem der Dienst schon angehalten war: Die Überwachung soll weiterlaufen.
  if ServiceWasStopped and not InstallFinished then
    StartOwnService;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Parameters: String;
  Code: Integer;
begin
  if CurUninstallStep <> usUninstall then
    exit;

  Parameters := 'setup remove';
  if (ExpandConstant('{param:DELETEDATA|0}') = '1')
    or (not UninstallSilent and (MsgBox(CustomMessage('DeleteData'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES)) then
    Parameters := Parameters + ' --delete-data';

  StopOwnService;
  Code := Run(ExpandConstant('{app}\Service\OpenSentinel.Service.exe'), Parameters);
  if Code <> 0 then
    SuppressibleMsgBox(FmtMessage(CustomMessage('RemoveIncomplete'), [IntToStr(Code)]), mbError, MB_OK, IDOK);

  if ServiceExists then
    Run(ExpandConstant('{sys}\sc.exe'), 'delete OpenSentinel');
end;
