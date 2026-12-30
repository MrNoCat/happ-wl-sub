@echo off
setlocal
cd /d "%~dp0" || exit /b 1
set "PYTHONUTF8=1"
set "FILES=sub.txt sub_base64.txt sub_auto.json sub_auto_x26.json status.json"
git diff --cached --quiet || (echo Commit or unstage pending changes first. & exit /b 1)
git diff --quiet -- %FILES% || (echo Save outstanding subscription changes first. & exit /b 1)
if not defined PROBE_ORIGIN (echo Set PROBE_ORIGIN first. & exit /b 1)
if not exist sources.local.txt (echo Create sources.local.txt first. & exit /b 1)
python -u scripts\build_sub.py --mode full --sources sources.local.txt
if errorlevel 1 exit /b 1
set "HAS_CHANGES="
for /f "delims=" %%L in ('git status --porcelain -- %FILES%') do set "HAS_CHANGES=1"
if not defined HAS_CHANGES (echo No changes. & exit /b 0)
echo WARNING: the subscription includes usable VLESS credentials.
choice /C YN /N /M "Authorized for distribution? Commit and push current branch [Y/N] "
if errorlevel 2 exit /b 0
if not errorlevel 1 exit /b 1
python scripts\build_sub.py --mode check || exit /b 1
git add -- %FILES% || exit /b 1
git diff --cached --quiet -- %FILES% && exit /b 0
git commit -m "chore: publish verified subscription" --only -- %FILES% || exit /b 1
git push origin HEAD || exit /b 1
exit /b 0
