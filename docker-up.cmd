@echo off
setlocal
cd /d "%~dp0"

echo === gh-heatmap bot: docker start ===
tasklist /FI "IMAGENAME eq ghheatmapd.exe" 2>nul | "%SystemRoot%\System32\find.exe" /I "ghheatmapd.exe" >nul
if not errorlevel 1 (
  echo [!!] ghheatmapd.exe is still running. Close the bot window and run again,
  echo      otherwise the DB copy may be broken.
  pause
  exit /b 1
)
echo.

if not exist "data" mkdir "data"

if not exist "data\.env" (
  if exist ".env" (
    copy /y ".env" "data\.env" >nul
    set "COPIED_ENV=1"
    echo [ok] .env -^> data\.env
  ) else (
    echo [!!] data\.env not found. Put your .env into data\ and run again.
    pause
    exit /b 1
  )
) else (
  echo [ok] data\.env already in place
)

if not exist "data\gh-heatmap.db" (
  if defined COPIED_ENV (
    if exist "gh-heatmap.db" (
      copy /y "gh-heatmap.db" "data\" >nul
      if exist "gh-heatmap.db-wal" copy /y "gh-heatmap.db-wal" "data\" >nul
      if exist "gh-heatmap.db-shm" copy /y "gh-heatmap.db-shm" "data\" >nul
      echo [ok] database -^> data\
    ) else (
      echo [i] no database next to .env - an empty one will be created
    )
  ) else (
    echo [i] data\.env was already there, no DB next to it - an empty one will be created
  )
) else (
  echo [ok] data\gh-heatmap.db already in place
)

echo.
echo docker compose up -d --build
docker compose up -d --build
if errorlevel 1 (
  echo.
  echo [!!] docker compose failed. Is Docker Desktop running?
  pause
  exit /b 1
)

echo.
echo --- logs (Ctrl+C detaches, the bot keeps running) ---
docker compose logs -f
