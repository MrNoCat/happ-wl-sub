@echo off
chcp 65001 >nul
cd /d "%~dp0"
set PYTHONIOENCODING=utf-8
set "IFACE=Ethernet"
python -u scripts\build_sub.py --interface "%IFACE%" --max-ms 400 --limit 8
if errorlevel 1 (
    echo Ошибка сборки подписки.
    exit /b 1
)
git add sub.txt sub_base64.txt sub_auto.json sub_auto_x26.json status.json
git diff --cached --quiet
if errorlevel 1 (
    git commit -m "chore: update RU-verified fast sub"
    git -c http.sslBackend=openssl -c http.version=HTTP/1.1 push origin main
) else (
    echo Изменений нет.
)
