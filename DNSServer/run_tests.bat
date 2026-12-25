@echo off
setlocal
set "compiler=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%compiler%" set "compiler=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
if not exist "%compiler%" (
    echo C# compiler not found. Windows .NET Framework 4.x is required.
    exit /b 1
)
pushd "%~dp0.." || exit /b 1
if not exist "DNSServer\Tests\bin" mkdir "DNSServer\Tests\bin"
"%compiler%" /nologo /langversion:5 /target:exe /out:"DNSServer\Tests\bin\DNSServer.exe" "DNSServer\CSharp\DNSServer.cs"
if errorlevel 1 goto failed
"%compiler%" /nologo /langversion:5 /target:exe /out:"DNSServer\Tests\bin\TestDNSServer.exe" "DNSServer\Tests\TestDNSServer.cs"
if errorlevel 1 goto failed
"DNSServer\Tests\bin\TestDNSServer.exe" "%CD%"
set "testExitCode=%ERRORLEVEL%"
popd
exit /b %testExitCode%
:failed
popd
exit /b 1