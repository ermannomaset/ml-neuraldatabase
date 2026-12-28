@echo off
rem ML Database - build with the Microsoft C++ compiler (Visual Studio 2022 Build Tools).
rem Produces build-msvc\ml-database.exe, ml-database-hooks.exe, ndb_tests.exe.
rem ml-database-hooks.exe is the command-line program with the fault-injection entry
rem (environment variable NDB_FAULT) compiled in: for tests only.
rem Run from a "x64 Native Tools Command Prompt", or let this script find vcvars64.bat.
setlocal
where cl >nul 2>&1
if errorlevel 1 (
  if exist "%ProgramFiles(x86)%\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" (
    call "%ProgramFiles(x86)%\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
  ) else (
    echo cl.exe not found: open a Visual Studio x64 developer prompt first.
    exit /b 1
  )
)
if not exist "%~dp0build-msvc" mkdir "%~dp0build-msvc"
pushd "%~dp0build-msvc"
set FLAGS=/nologo /std:c++20 /EHsc /O2 /W4 /permissive- /utf-8 /I..\src
set LIB_SRC=..\src\crypto.cpp ..\src\simd.cpp ..\src\text.cpp ..\src\platform.cpp ..\src\net.cpp ..\src\cells.cpp ..\src\archive.cpp ..\src\query.cpp
cl %FLAGS% %LIB_SRC% ..\src\main.cpp /Fe:ml-database.exe || goto :failed
cl %FLAGS% /DNDB_TEST_HOOKS %LIB_SRC% ..\src\main.cpp /Fe:ml-database-hooks.exe || goto :failed
cl %FLAGS% %LIB_SRC% ..\tests\ndb_tests.cpp /Fe:ndb_tests.exe || goto :failed
popd
echo built build-msvc\ml-database.exe, ml-database-hooks.exe, ndb_tests.exe
exit /b 0
:failed
popd
echo build failed
exit /b 1
