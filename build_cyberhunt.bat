@echo off
setlocal
pushd "%~dp0"

echo ============================================================
echo  CyberHunt - onefile windowed build
echo ============================================================
echo.

py -3.13 -m pip install --upgrade PySide6 pyinstaller requests beautifulsoup4 dpkt
if errorlevel 1 goto :error

echo.
echo [*] Building CyberHunt_v5_Upgrade.exe ...
py -3.13 -m PyInstaller --noconfirm --clean CyberHunt_v5_Upgrade.spec
if errorlevel 1 goto :error

echo.
echo Build selesai: dist\CyberHunt_v5_Upgrade.exe
popd
exit /b 0

:error
echo.
echo BUILD GAGAL
popd
exit /b 1
