@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

set "OUTDIR=build"
set "TARGET=%OUTDIR%\Vesper.exe"
set "RC=%OUTDIR%\vesper.res"

echo [*] Vesper build

if not exist "vendor\sqlite3.c" (
  echo [!] vendor\sqlite3.c missing.
  echo     Download the SQLite amalgamation from https://sqlite.org/download.html
  echo     and extract sqlite3.c + sqlite3.h into vendor\
  exit /b 1
)
if not exist "vendor\sqlite3.h" (
  echo [!] vendor\sqlite3.h missing.
  exit /b 1
)

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" set "VSWHERE=%ProgramFiles%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
  echo [!] vswhere.exe not found. Install Visual Studio 2022 Build Tools.
  exit /b 1
)

set "VSPATH="
for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSPATH=%%i"
if "%VSPATH%"=="" (
  echo [!] MSVC x64 toolset not found in any VS installation.
  exit /b 1
)

call "%VSPATH%\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
if errorlevel 1 (
  echo [!] vcvars64.bat failed.
  exit /b 1
)

if not exist "%OUTDIR%" mkdir "%OUTDIR%"

set "DEFS=/DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN /DNOMINMAX /D_WIN32_WINNT=0x0A00 /D_WINDOWS /D_CRT_SECURE_NO_WARNINGS"
set "CFLAGS=/nologo /std:c++20 /O2 /Oi /Gy /Gw /GS- /MT /EHsc /permissive- /W3 /guard:cf /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /utf-8 /Fo%OUTDIR%\ %DEFS%"
set "LFLAGS=/nologo /SUBSYSTEM:WINDOWS /ENTRY:wWinMainCRTStartup /MANIFEST:EMBED /MANIFESTINPUT:res\manifest.xml /INCREMENTAL:NO /OPT:REF /OPT:ICF /DEBUG:NONE /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /GUARD:CF /OUT:%TARGET%"
set "LIBS=winhttp.lib crypt32.lib bcrypt.lib gdiplus.lib ole32.lib oleaut32.lib wbemuuid.lib shlwapi.lib comdlg32.lib user32.lib gdi32.lib advapi32.lib shell32.lib oleacc.lib"

echo [*] compiling resources
rc /nologo /fo "%RC%" res\vesper.rc
if errorlevel 1 goto :fail

echo [*] compiling sources
cl %CFLAGS% src\*.cpp vendor\sqlite3.c /c
if errorlevel 1 goto :fail

echo [*] linking
link %LFLAGS% %OUTDIR%\*.obj "%RC%" %LIBS%
if errorlevel 1 goto :fail

if defined SIGN_CERT (
  echo [*] signing
  signtool sign /fd sha256 /tr http://timestamp.digicert.com /td sha256 /f "%SIGN_CERT%" /p "%SIGN_PASS%" "%TARGET%"
  if errorlevel 1 echo [!] signing failed, binary is unsigned
)

for %%f in ("%TARGET%") do echo [+] built %%~ff  (%%~zf bytes)
echo [+] done
exit /b 0

:fail
echo [!] build failed
exit /b 1