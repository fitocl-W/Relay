; Relay 安装脚本（Inno Setup 6）
; 由 scripts\build-windows.ps1 调用：ISCC /DAppVersion=x.y.z installer\relay.iss
;
; 升级机制：安装包通过 AppGuid 在注册表中找到旧版本，自动沿用原安装目录与上次的选项。
; AppGuid 与 Python 版（3.x）相同：4.0 直接覆盖升级旧版本。
; !!! AppGuid 一旦发布就永远不要修改，否则新安装包会找不到旧版本 !!!
;
; /DTest：本机测试用的安装包——不可卸载、不写注册表、不建快捷方式、不关闭正在运行的 Relay，
;         配合 /VERYSILENT /DIR=<临时目录> 使用，测试完直接删除目录即可。

#ifndef AppVersion
  #define AppVersion "4.1.1"
#endif
#ifdef Test
  #define AppGuid "5B0E7C2A-3F4D-4B8E-9C61-7A2D0E4F9B13"
#else
  #define AppGuid "426D3D38-7CB8-4927-A862-A9F30ED09545"
#endif
#define AppName "Relay"
#define AppExe "Relay.exe"
#define AppUserModelID "Fitoc.TunnelProxy.2"
; 3.1.x 及以前的名称：升级时清理旧版本的程序文件与快捷方式
#define OldName "服务器代理隧道工具"
#define OldExe "Tunnel.exe"

[Setup]
AppId={{{#AppGuid}}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=fitocl-W
AppPublisherURL=https://github.com/fitocl-W/Relay
AppSupportURL=https://github.com/fitocl-W/Relay/issues
DefaultDirName={autopf}\Relay
DefaultGroupName={#AppName}
UsePreviousGroup=no
DisableProgramGroupPage=yes
DisableWelcomePage=no
; 目录页始终显示，默认填入旧版本的安装目录：
;   保持原目录 -> 覆盖升级；换成新目录 -> 在新位置完整安装
DisableDirPage=no
UsePreviousAppDir=yes
UsePreviousTasks=yes
UsePreviousPrivileges=yes
DirExistsWarning=no
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=..\dist
#ifdef Test
OutputBaseFilename=RelaySetup-{#AppVersion}-test
Uninstallable=no
CreateUninstallRegKey=no
#else
OutputBaseFilename=RelaySetup-{#AppVersion}
#endif
SetupIconFile=..\assets\app.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
WizardStyle=modern
WizardImageFile=wizard-164.bmp,wizard-246.bmp,wizard-328.bmp
WizardSmallImageFile=wizard-small-55.bmp,wizard-small-83.bmp,wizard-small-110.bmp
Compression=lzma2/ultra64
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; 安装结束时通知系统刷新图标缓存：覆盖升级后桌面快捷方式立即显示新图标
ChangesAssociations=yes
#ifdef Test
CloseApplications=no
#else
CloseApplications=yes
#endif
RestartApplications=no
VersionInfoVersion={#AppVersion}
VersionInfoDescription={#AppName} 安装程序

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式(&D)"; GroupDescription: "附加快捷方式："

[Files]
Source: "..\target\release\relay.exe"; DestDir: "{app}"; DestName: "{#AppExe}"; Flags: ignoreversion
; 同一个文件再放一份只供安装前解压到临时目录：用它通知正在运行的 Relay 退出（压缩包里只存一份）
Source: "..\target\release\relay.exe"; Flags: dontcopy
Source: "..\LICENSE"; DestDir: "{app}\licenses"; DestName: "LICENSE-Relay.txt"; Flags: ignoreversion
Source: "..\assets\fonts\OFL-SourceSerif4.txt"; DestDir: "{app}\licenses"; Flags: ignoreversion
Source: "..\assets\fonts\OFL-SarasaGothic.txt"; DestDir: "{app}\licenses"; Flags: ignoreversion
Source: "..\assets\fonts\OFL-CascadiaMono.txt"; DestDir: "{app}\licenses"; Flags: ignoreversion
Source: "..\target\release\THIRD-PARTY-LICENSES.txt"; DestDir: "{app}\licenses"; Flags: ignoreversion

; 只向 Windows 注册完整字体。目标目录跟随安装范围，已有文件不覆盖，卸载也不移除共享字体。
#ifndef Test
Source: "..\assets\fonts\SourceSerif4-Variable.ttf"; DestDir: "{autofonts}"; FontInstall: "Source Serif 4 Regular"; Check: NeedSystemFont(1); Flags: onlyifdoesntexist uninsneveruninstall solidbreak
Source: "..\assets\fonts\SarasaUiSC-Regular.ttf"; DestDir: "{autofonts}"; FontInstall: "Sarasa UI SC"; Check: NeedSystemFont(2); Flags: onlyifdoesntexist uninsneveruninstall solidbreak
Source: "..\assets\fonts\SarasaUiSC-SemiBold.ttf"; DestDir: "{autofonts}"; FontInstall: "Sarasa UI SC SemiBold"; Check: NeedSystemFont(4); Flags: onlyifdoesntexist uninsneveruninstall solidbreak
Source: "..\assets\fonts\CascadiaMono.ttf"; DestDir: "{autofonts}"; FontInstall: "Cascadia Mono Regular"; Check: NeedSystemFont(8); Flags: onlyifdoesntexist uninsneveruninstall solidbreak
#endif
; 测试包和不支持按用户安装字体的旧系统只写应用目录，不注册系统字体。
Source: "..\assets\fonts\SourceSerif4-Variable.ttf"; DestDir: "{app}\fonts"; Check: NeedLocalFont(1); Flags: onlyifdoesntexist
Source: "..\assets\fonts\SarasaUiSC-Regular.ttf"; DestDir: "{app}\fonts"; Check: NeedLocalFont(2); Flags: onlyifdoesntexist
Source: "..\assets\fonts\SarasaUiSC-SemiBold.ttf"; DestDir: "{app}\fonts"; Check: NeedLocalFont(4); Flags: onlyifdoesntexist
Source: "..\assets\fonts\CascadiaMono.ttf"; DestDir: "{app}\fonts"; Check: NeedLocalFont(8); Flags: onlyifdoesntexist

#ifndef Test
[InstallDelete]
; 从 Python 版（3.x）升级：清理旧的运行库
Type: filesandordirs; Name: "{app}\_internal"
; 改名 Relay 前的旧版本：清理旧 exe 与快捷方式
Type: files; Name: "{app}\{#OldExe}"
Type: files; Name: "{autodesktop}\{#OldName}.lnk"
Type: filesandordirs; Name: "{autoprograms}\{#OldName}"

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExe}"; AppUserModelID: "{#AppUserModelID}"
Name: "{group}\卸载 {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon; AppUserModelID: "{#AppUserModelID}"

[Run]
Filename: "{app}\{#AppExe}"; Description: "立即运行 {#AppName}"; Flags: nowait postinstall skipifsilent
#endif

[UninstallDelete]
Type: filesandordirs; Name: "{app}\_internal"
Type: dirifempty; Name: "{app}\licenses"

[Code]
const
  UninstallKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{{#AppGuid}}_is1';

var
  InstalledVersion, InstalledDir: String;
  FontMask: Integer;

function RegisterWithWindows(): Boolean;
var
  Version: TWindowsVersion;
begin
#ifdef Test
  Result := False;
#else
  GetWindowsVersionEx(Version);
  Result := IsAdminInstallMode or (Version.Major > 10) or
    ((Version.Major = 10) and (Version.Build >= 17134));
#endif
end;

function NeedSystemFont(Bit: Integer): Boolean;
begin
  Result := RegisterWithWindows() and ((FontMask and Bit) = 0);
end;

function NeedLocalFont(Bit: Integer): Boolean;
begin
  Result := (not RegisterWithWindows()) and ((FontMask and Bit) = 0);
end;

{ 只接受指向现存字体文件的注册项，不能用残留的注册名代替可用文件。 }
function RegisteredFile(RootKey: Integer; Key, Value, FontDir: String): Boolean;
var
  Path: String;
begin
  Result := False;
  if not RegQueryStringValue(RootKey, Key, Value, Path) then Exit;
  if Path = '' then Exit;
  if ExtractFileDir(Path) = '' then Path := AddBackslash(FontDir) + Path;
  Result := FileExists(Path);
end;

function Registered(Name: String): Boolean;
var
  Key, Value: String;
begin
  Key := 'Software\Microsoft\Windows NT\CurrentVersion\Fonts';
  Value := Name + ' (TrueType)';
  Result := RegisteredFile(HKLM, Key, Value, ExpandConstant('{commonfonts}'));
  if (not Result) and (not IsAdminInstallMode) then
    Result := RegisteredFile(HKCU, Key, Value, ExpandConstant('{userfonts}'));
end;

function DetectFonts(Exe: String): Boolean;
var
  Args: String;
  Code: Integer;
begin
  Args := '--font-status';
  if IsAdminInstallMode then Args := '--font-status-machine';
  Result := Exec(Exe, Args, '', SW_HIDE, ewWaitUntilTerminated, Code)
    and (Code >= 64) and (Code <= 79);
  if not Result then Exit;
  FontMask := Code - 64;
  if Registered('Source Serif 4') or Registered('Source Serif 4 Regular') then
    FontMask := FontMask or 1;
  if Registered('Sarasa UI SC') or Registered('Sarasa UI SC Regular') or Registered('更纱黑体 UI SC') then
    FontMask := FontMask or 2;
  if Registered('Sarasa UI SC SemiBold') or Registered('更纱黑体 UI SC SemiBold') then
    FontMask := FontMask or 4;
  if Registered('Cascadia Mono') or Registered('Cascadia Mono Regular') then
    FontMask := FontMask or 8;
#ifdef Test
  { 仅可在隔离测试包模拟已有字重。 }
  Code := StrToIntDef(ExpandConstant('{param:TestFontMask|-1}'), -1);
  if (Code >= 0) and (Code <= 15) then FontMask := Code;
#endif
  Log(Format('Relay font mask: %d (1=Source Serif 4, 2=Sarasa Regular, 4=Sarasa SemiBold, 8=Cascadia Mono)', [FontMask]));
end;

{ 读取旧版本信息：先查当前用户安装，再查所有用户安装 }
function ReadInstalled(): Boolean;
begin
  Result := RegQueryStringValue(HKCU, UninstallKey, 'DisplayVersion', InstalledVersion);
  if Result then
    RegQueryStringValue(HKCU, UninstallKey, 'InstallLocation', InstalledDir)
  else begin
    Result := RegQueryStringValue(HKLM, UninstallKey, 'DisplayVersion', InstalledVersion);
    if Result then
      RegQueryStringValue(HKLM, UninstallKey, 'InstallLocation', InstalledDir);
  end;
end;

function InitializeSetup(): Boolean;
begin
  ReadInstalled();
  Result := True;
end;

function SameDir(A, B: String): Boolean;
begin
  Result := CompareText(RemoveBackslashUnlessRoot(A), RemoveBackslashUnlessRoot(B)) = 0;
end;

{ 让正在运行的 Relay（4.0 及以后）保存流量统计、断开连接后退出；最多等 5 秒。
  3.x（Python 版）不认识这个命令，由后面的「自动关闭程序」处理。 }
procedure QuitRunning(Exe: String);
var
  Code: Integer;
begin
#ifndef Test
  if FileExists(Exe) then
    Exec(Exe, '--quit', '', SW_HIDE, ewWaitUntilTerminated, Code);
#endif
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  ExtractTemporaryFile('relay.exe');
  if not DetectFonts(ExpandConstant('{tmp}\relay.exe')) then begin
    Result := '无法检测已安装的字体。未关闭正在运行的 Relay，请重试。';
    Exit;
  end;
  QuitRunning(ExpandConstant('{tmp}\relay.exe'));
  Result := '';
end;

function InitializeUninstall(): Boolean;
begin
  QuitRunning(ExpandConstant('{app}\{#AppExe}'));
  Result := True;
end;

procedure InitializeWizard();
var
  Note: String;
begin
  if InstalledVersion <> '' then begin
    Note := '';
    if (Length(InstalledVersion) > 0) and (InstalledVersion[1] < '4') then
      Note := #13#10#13#10 + '4.0 起设置保存在 ~/.ssh/relay.json，首次启动会自动导入旧版的设置与流量统计。';
    WizardForm.WelcomeLabel1.Caption := '升级{#AppName}';
    WizardForm.WelcomeLabel2.Caption := '检测到已安装版本 ' + InstalledVersion + '，位置：' + #13#10 +
      RemoveBackslashUnlessRoot(InstalledDir) + #13#10#13#10 +
      '下一步可以选择安装位置：' + #13#10 +
      '· 保持原目录：覆盖升级到 {#AppVersion}' + #13#10 +
      '· 选择新目录：在新位置完整安装' + #13#10#13#10 +
      '服务器配置不受影响。如果程序正在运行，安装时会自动关闭它。' + Note;
  end;
end;

function UpdateReadyMemo(Space, NewLine, MemoUserInfoInfo, MemoDirInfo, MemoTypeInfo,
  MemoComponentsInfo, MemoGroupInfo, MemoTasksInfo: String): String;
var
  Mode: String;
begin
  if InstalledVersion = '' then
    Mode := '全新安装'
  else if SameDir(WizardDirValue(), InstalledDir) then
    Mode := '覆盖升级（原目录，' + InstalledVersion + ' → {#AppVersion}）'
  else
    Mode := '全新安装到新目录（原目录 ' + RemoveBackslashUnlessRoot(InstalledDir) + ' 中的旧版本不会被改动）';
  Result := '安装方式：' + NewLine + Space + Mode + NewLine + NewLine + MemoDirInfo;
  if RegisterWithWindows() then
    Result := Result + NewLine + NewLine + '字体' + NewLine + Space +
      '仅补装缺少的字体，包括 Source Serif 4、更纱黑体 UI SC（常规、半粗）和 Cascadia Mono。' +
      '字体对所选安装范围内的其他应用也可用，卸载 Relay 时将保留。'
  else
    Result := Result + NewLine + NewLine + '缺少的字体仅安装在 Relay 目录。';
  if MemoTasksInfo <> '' then
    Result := Result + NewLine + NewLine + MemoTasksInfo;
end;

// ---------------------------------------------------------------------------
// 以下为简体中文界面文字（Inno Setup 官方未内置简体中文，此处覆盖向导中会出现的文字）
// ---------------------------------------------------------------------------

[Messages]
SetupAppTitle=安装
SetupWindowTitle=安装 - %1
UninstallAppTitle=卸载
UninstallAppFullTitle=%1 卸载
InformationTitle=信息
ConfirmTitle=确认
ErrorTitle=错误
SetupLdrStartupMessage=现在将安装 %1。是否继续？
LdrCannotCreateTemp=无法创建临时文件，安装已中止
LdrCannotExecTemp=无法运行临时目录中的文件，安装已中止
SetupAlreadyRunning=安装程序已经在运行。
WindowsVersionNotSupported=此程序不支持你电脑上的 Windows 版本。
OnlyOnTheseArchitectures=此程序只能安装在以下处理器架构的 Windows 上：%n%n%1
AdminPrivilegesRequired=安装此程序需要管理员权限。
PowerUserPrivilegesRequired=安装此程序需要管理员或 Power Users 组成员权限。
SetupAppRunningError=安装程序检测到 %1 正在运行。%n%n请先关闭它，然后单击“确定”继续，或单击“取消”退出。
UninstallAppRunningError=卸载程序检测到 %1 正在运行。%n%n请先关闭它，然后单击“确定”继续，或单击“取消”退出。
PrivilegesRequiredOverrideTitle=选择安装模式
PrivilegesRequiredOverrideInstruction=选择安装模式
PrivilegesRequiredOverrideText1=%1 可以为所有用户安装（需要管理员权限），也可以仅为你安装。
PrivilegesRequiredOverrideText2=%1 可以仅为你安装，也可以为所有用户安装（需要管理员权限）。
PrivilegesRequiredOverrideAllUsers=为所有用户安装(&A)
PrivilegesRequiredOverrideAllUsersRecommended=为所有用户安装（推荐）(&A)
PrivilegesRequiredOverrideCurrentUser=仅为我安装(&M)
PrivilegesRequiredOverrideCurrentUserRecommended=仅为我安装（推荐）(&M)
ErrorInternal2=内部错误：%1
ErrorFunctionFailedNoCode=%1 失败
ErrorFunctionFailed=%1 失败；代码 %2
ErrorFunctionFailedWithMessage=%1 失败；代码 %2。%n%3
ErrorExecutingProgram=无法运行文件：%n%1
ExitSetupTitle=退出安装
ExitSetupMessage=安装尚未完成。如果现在退出，程序将不会被安装。%n%n你可以以后再运行安装程序完成安装。%n%n确定要退出安装吗？
AboutSetupMenuItem=关于安装程序(&A)...
AboutSetupTitle=关于安装程序
ButtonBack=< 上一步(&B)
ButtonNext=下一步(&N) >
ButtonInstall=安装(&I)
ButtonOK=确定
ButtonCancel=取消
ButtonYes=是(&Y)
ButtonYesToAll=全部是(&A)
ButtonNo=否(&N)
ButtonNoToAll=全部否(&O)
ButtonFinish=完成(&F)
ButtonBrowse=浏览(&B)...
ButtonWizardBrowse=浏览(&R)...
ButtonNewFolder=新建文件夹(&M)
SelectLanguageTitle=选择安装语言
SelectLanguageLabel=选择安装时使用的语言。
ClickNext=单击“下一步”继续，或单击“取消”退出安装。
BrowseDialogTitle=浏览文件夹
BrowseDialogLabel=在下面的列表中选择一个文件夹，然后单击“确定”。
NewFolderName=新建文件夹
WelcomeLabel1=欢迎使用 [name] 安装向导
WelcomeLabel2=本向导将在你的电脑上安装 [name/ver]。%n%n安装完成后，可以通过桌面或开始菜单的快捷方式启动。已有的服务器配置会自动保留。
WizardSelectDir=选择安装位置
SelectDirDesc=要将 [name] 安装到哪里？
SelectDirLabel3=安装程序将把 [name] 安装到以下文件夹。
SelectDirBrowseLabel=单击“下一步”继续。如果要选择其他文件夹，请单击“浏览”。
DiskSpaceGBLabel=至少需要 [gb] GB 的可用磁盘空间。
DiskSpaceMBLabel=至少需要 [mb] MB 的可用磁盘空间。
CannotInstallToNetworkDrive=无法安装到网络驱动器。
CannotInstallToUNCPath=无法安装到 UNC 路径。
InvalidPath=请输入带盘符的完整路径，例如：%n%nC:\APP%n%n或如下格式的 UNC 路径：%n%n\\server\share
InvalidDrive=所选的驱动器或 UNC 共享不存在或无法访问，请重新选择。
DiskSpaceWarningTitle=磁盘空间不足
DiskSpaceWarning=安装至少需要 %1 KB 的可用空间，但所选驱动器只有 %2 KB 可用。%n%n仍要继续吗？
DirNameTooLong=文件夹名称或路径太长。
InvalidDirName=文件夹名称无效。
BadDirName32=文件夹名称不能包含以下字符：%n%n%1
DirExistsTitle=文件夹已存在
DirExists=文件夹：%n%n%1%n%n已经存在。仍要安装到该文件夹吗？
DirDoesntExistTitle=文件夹不存在
DirDoesntExist=文件夹：%n%n%1%n%n不存在。要创建该文件夹吗？
WizardSelectTasks=选择附加任务
SelectTasksDesc=要执行哪些附加任务？
SelectTasksLabel2=选择安装 [name] 时要执行的附加任务，然后单击“下一步”。
WizardReady=准备安装
ReadyLabel1=安装程序已准备好在你的电脑上安装 [name]。
ReadyLabel2a=单击“安装”开始安装。如需查看或修改设置，请单击“上一步”。
ReadyLabel2b=单击“安装”开始安装。
ReadyMemoUserInfo=用户信息：
ReadyMemoDir=安装位置：
ReadyMemoType=安装类型：
ReadyMemoComponents=选择的组件：
ReadyMemoGroup=开始菜单文件夹：
ReadyMemoTasks=附加任务：
WizardPreparing=正在准备安装
PreparingDesc=安装程序正在准备在你的电脑上安装 [name]。
PreviousInstallNotCompleted=上一个程序的安装或卸载尚未完成，需要重启电脑才能完成。%n%n重启后请再次运行安装程序。
CannotContinue=安装无法继续。请单击“取消”退出。
ApplicationsFound=以下程序正在使用需要更新的文件。建议允许安装程序自动关闭这些程序。
ApplicationsFound2=以下程序正在使用需要更新的文件。建议允许安装程序自动关闭这些程序。安装完成后，安装程序会尝试重新启动它们。
CloseApplications=自动关闭这些程序(&A)
DontCloseApplications=不要关闭这些程序(&D)
ErrorCloseApplications=安装程序无法自动关闭所有程序。建议先关闭正在使用相关文件的程序，然后再继续。
PrepareToInstallNeedsRestart=安装程序需要重启电脑。重启后请再次运行安装程序完成 [name] 的安装。%n%n要现在重启吗？
WizardInstalling=正在安装
InstallingLabel=正在安装 [name]，请稍候。
FinishedHeadingLabel=[name] 安装完成
FinishedLabelNoIcons=已在你的电脑上安装 [name]。
FinishedLabel=已在你的电脑上安装 [name]。可以通过创建的快捷方式启动它。
ClickFinish=单击“完成”退出安装程序。
FinishedRestartLabel=要完成 [name] 的安装，需要重启电脑。要现在重启吗？
FinishedRestartMessage=要完成 [name] 的安装，需要重启电脑。%n%n要现在重启吗？
ShowReadmeCheck=是，查看自述文件
YesRadio=是，立即重启电脑(&Y)
NoRadio=否，稍后重启(&N)
RunEntryExec=运行 %1
RunEntryShellExec=查看 %1
StatusClosingApplications=正在关闭程序...
StatusCreateDirs=正在创建文件夹...
StatusExtractFiles=正在解压文件...
StatusCreateIcons=正在创建快捷方式...
StatusCreateIniEntries=正在写入 INI 项...
StatusCreateRegistryEntries=正在写入注册表...
StatusRegisterFiles=正在注册文件...
StatusSavingUninstall=正在保存卸载信息...
StatusRunProgram=正在完成安装...
StatusRestartingApplications=正在重新启动程序...
StatusRollback=正在撤销更改...
ErrorInternal=内部错误：%1
ErrorCreatingDir=无法创建文件夹“%1”
ErrorTooManyFilesInDir=无法在文件夹“%1”中创建文件，因为其中的文件太多
ExistingFileReadOnly2=无法替换已有的文件，因为它是只读的。
ExistingFileReadOnlyRetry=去掉只读属性并重试(&R)
ExistingFileReadOnlyKeepExisting=保留已有的文件(&K)
ErrorReadingExistingDest=读取已有文件时出错：
FileExistsSelectAction=选择操作
FileExists2=文件已经存在。
FileExistsOverwriteExisting=覆盖已有的文件(&O)
FileExistsKeepExisting=保留已有的文件(&K)
FileExistsOverwriteOrKeepAll=以后的冲突都这样处理(&D)
ExistingFileNewerSelectAction=选择操作
ExistingFileNewer2=已有的文件比安装程序要安装的文件更新。
ExistingFileNewerOverwriteExisting=覆盖已有的文件(&O)
ExistingFileNewerKeepExisting=保留已有的文件（推荐）(&K)
ExistingFileNewerOverwriteOrKeepAll=以后的冲突都这样处理(&D)
ErrorChangingAttr=更改已有文件的属性时出错：
ErrorCreatingTemp=在目标文件夹中创建文件时出错：
ErrorReadingSource=读取源文件时出错：
ErrorCopying=复制文件时出错：
ErrorReplacingExistingFile=替换已有文件时出错：
ErrorRestartReplace=重启后替换失败：
ErrorRenamingTemp=重命名目标文件夹中的文件时出错：
ErrorRegisterServer=无法注册 DLL/OCX：%1
ErrorRegSvr32Failed=RegSvr32 失败，退出代码 %1
ErrorRegisterTypeLib=无法注册类型库：%1
ErrorOpeningReadme=打开自述文件时出错。
ErrorRestartingComputer=安装程序无法重启电脑，请手动重启。
UninstallNotFound=文件“%1”不存在，无法卸载。
UninstallOpenError=无法打开文件“%1”，无法卸载
UninstallUnsupportedVer=此版本的卸载程序无法识别卸载日志“%1”的格式，无法卸载
UninstallUnknownEntry=卸载日志中有未知条目（%1）
ConfirmUninstall=确定要完全移除 %1 及其所有组件吗？%n%n你的服务器配置（~/.ssh/config 与 ~/.ssh/relay.json）不会被删除。
UninstallOnlyOnWin64=此程序只能在 64 位 Windows 上卸载。
OnlyAdminCanUninstall=只有管理员才能卸载此程序。
UninstallStatusLabel=正在从你的电脑中移除 %1，请稍候。
UninstalledAll=已成功从你的电脑中移除 %1。
UninstalledMost=%1 卸载完成。%n%n部分项目无法移除，可以手动删除。
UninstalledAndNeedsRestart=要完成 %1 的卸载，需要重启电脑。%n%n要现在重启吗？
UninstallDataCorrupted=文件“%1”已损坏，无法卸载
WizardUninstalling=卸载状态
StatusUninstalling=正在卸载 %1...
AbortRetryIgnoreSelectAction=选择操作
AbortRetryIgnoreRetry=重试(&T)
AbortRetryIgnoreIgnore=忽略错误并继续(&I)
AbortRetryIgnoreCancel=取消安装
SetupAborted=安装未完成。%n%n请解决问题后重新运行安装程序。
EntryAbortRetryIgnore=单击“重试”再试一次，单击“忽略”继续，或单击“取消”退出安装。
FileAbortRetryIgnoreSkipNotRecommended=跳过此文件（不推荐）(&S)
FileAbortRetryIgnoreIgnoreNotRecommended=忽略错误并继续（不推荐）(&I)
SourceIsCorrupted=源文件已损坏
SourceDoesntExist=源文件“%1”不存在

[CustomMessages]
NameAndVersion=%1 版本 %2
AdditionalIcons=附加快捷方式：
CreateDesktopIcon=创建桌面快捷方式(&D)
LaunchProgram=运行 %1
UninstallProgram=卸载 %1
