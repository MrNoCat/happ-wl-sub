@echo off
chcp 65001 >nul
cd /d "%~dp0"
set PYTHONIOENCODING=utf-8
python -u scripts\build_sub.py --max-ms 200 --limit 5
echo.
echo Готово! Если репозиторий привязан к GitHub, нажмите любую клавишу для git push (или закройте окно).
pause
git add sub.txt sub_base64.txt status.json
git commit -m "chore: manual local speed update"
git push
pause
