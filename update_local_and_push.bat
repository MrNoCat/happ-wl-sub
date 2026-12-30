@echo off
chcp 65001 >nul
cd /d "%~dp0"
set PYTHONIOENCODING=utf-8
python -u scripts\auto_update_local.py
if errorlevel 1 (
    echo.
    echo Ошибка обновления. Подробности в auto_update.log
    pause
    exit /b 1
)
echo.
echo Готово! Подписка обновлена и отправлена на GitHub.
