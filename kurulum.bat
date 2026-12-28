@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"

echo === School WhatsApp Security Bot — Kurulum ve Baslatma ===
echo.

where node >nul 2>nul
if errorlevel 1 goto no_node

node -e "require('node:sqlite')" >nul 2>nul
if errorlevel 1 goto old_node
echo Node.js surumu:
node -v

if exist ".env" goto env_ready
copy ".env.example" ".env" >nul
echo .env dosyasi olusturuldu. Google Safe Browsing icin .env icindeki GOOGLE_SAFE_BROWSING_API_KEY alanini doldurabilirsiniz.
goto env_done
:env_ready
echo .env dosyasi mevcut.
:env_done
echo.

if /I "%~1"=="--install" goto do_install
if exist "node_modules\whatsapp-web.js\" goto skip_install
:do_install
echo Bagimliliklar kuruluyor, bu islem birkac dakika surebilir...
call npm install
if errorlevel 1 goto fail
goto after_install
:skip_install
echo Bagimliliklar hazir (yeniden kurmak icin: kurulum.bat --install).
:after_install

set "HAS_BROWSER=0"
if exist "C:\Program Files\Google\Chrome\Application\chrome.exe" set "HAS_BROWSER=1"
if exist "C:\Program Files (x86)\Google\Chrome\Application\chrome.exe" set "HAS_BROWSER=1"
if exist "%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe" set "HAS_BROWSER=1"
if exist "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" set "HAS_BROWSER=1"
if exist "C:\Program Files\Microsoft\Edge\Application\msedge.exe" set "HAS_BROWSER=1"
if exist "%USERPROFILE%\.cache\puppeteer\" set "HAS_BROWSER=1"
if "%HAS_BROWSER%"=="0" (
  echo Sistemde Chrome/Edge bulunamadi, Puppeteer tarayicisi indiriliyor...
  call npx puppeteer browsers install chrome
  if errorlevel 1 goto fail
)

echo.
echo Proje derleniyor...
call npm run build
if errorlevel 1 goto fail

set "PANEL_ENABLED=true"
set "PANEL_PORT=3847"
if exist ".env" (
  for /f "usebackq tokens=1,* delims==" %%A in (".env") do (
    if /I "%%A"=="PANEL_ENABLED" if not "%%B"=="" set "PANEL_ENABLED=%%B"
    if /I "%%A"=="PANEL_PORT" if not "%%B"=="" set "PANEL_PORT=%%B"
  )
)

echo.
echo === Bot Baslatiliyor ===
echo - Ilk acilista veya oturum sifirlandiginda QR kodu BU TERMINALDE gosterilir.
echo   WhatsApp ^> Bagli Cihazlar ^> Cihaz Bagla adimindan taratin.
if /I not "%PANEL_ENABLED%"=="false" if not "%PANEL_ENABLED%"=="0" (
  echo - Kontrol Paneli: http://127.0.0.1:%PANEL_PORT%
  echo   Kayitli kisinin verilerini silmek ve yeni QR olusturmak icin paneldeki butonu kullanin.
  start "" /b powershell -NoProfile -WindowStyle Hidden -Command "Start-Sleep -Seconds 2; Start-Process 'http://127.0.0.1:%PANEL_PORT%'" >nul 2>nul
)
echo - Durdurmak icin: Ctrl+C
echo.

call npm start
if errorlevel 1 goto fail
pause
exit /b 0

:no_node
echo HATA: Node.js bulunamadi. https://nodejs.org adresinden Node.js 24 LTS kurup tekrar deneyin.
pause
exit /b 1

:old_node
echo HATA: Node.js 22.13 veya daha yeni surum gerekli (Node.js 24 onerilir). Kurulu surum:
node -v
pause
exit /b 1

:fail
echo.
echo HATA: Islem basarisiz oldu. Yukaridaki hata mesajini kontrol edin.
pause
exit /b 1
