@echo off
setlocal
cd /d "%~dp0"
set "PY=.venv\Scripts\python.exe"

if "%~1"=="" goto help
if /i "%~1"=="setup" goto setup

if not exist "%PY%" (
    echo [!] .venv not found. Run this first:  .\run setup
    exit /b 1
)

for %%D in (outputs\attacks outputs\benign outputs\ground_truth outputs\reports) do (
    if not exist "%%D" mkdir "%%D"
)

if /i "%~1"=="validate" goto validate
if /i "%~1"=="twin" goto twin
if /i "%~1"=="test" goto test
if /i "%~1"=="graph" goto graph
if /i "%~1"=="security" goto security
if /i "%~1"=="handoff" goto handoff
if /i "%~1"=="replay" goto replay
if /i "%~1"=="readiness" goto readiness
if /i "%~1"=="generate" goto generate
goto help

:setup
if not exist "%PY%" (
    echo Creating .venv ...
    py -3 -m venv .venv
    if errorlevel 1 python -m venv .venv
)
if not exist "%PY%" (
    echo [!] Could not create .venv. Make sure Python is installed.
    exit /b 1
)
"%PY%" -m pip install -r requirements.txt
exit /b %errorlevel%

:validate
"%PY%" src\validate_config.py %2
exit /b %errorlevel%

:twin
"%PY%" src\build_twin.py %2
exit /b %errorlevel%

:test
"%PY%" -m unittest discover -s tests
exit /b %errorlevel%

:graph
"%PY%" src\attack_graph.py %2
exit /b %errorlevel%

:security
"%PY%" src\cyber_handoff.py security
exit /b %errorlevel%

:handoff
"%PY%" src\cyber_handoff.py handoff
exit /b %errorlevel%

:replay
"%PY%" src\cyber_scenarios.py replay
exit /b %errorlevel%

:readiness
"%PY%" src\cyber_scenarios.py readiness
exit /b %errorlevel%

:generate
"%PY%" src\attacks\port_scan.py --seed 42 --start 2026-12-02T02:00:00+00:00
if errorlevel 1 exit /b 1
"%PY%" src\attacks\web_exploit.py --seed 42 --start 2026-12-02T02:00:00+00:00
if errorlevel 1 exit /b 1
"%PY%" src\benign\benign_traffic.py --seed 42 --start 2026-12-02T02:00:00+00:00
if errorlevel 1 exit /b 1
"%PY%" src\cyber_handoff.py handoff
if errorlevel 1 exit /b 1
"%PY%" src\attack_graph.py
if errorlevel 1 exit /b 1
"%PY%" src\cyber_scenarios.py replay
if errorlevel 1 exit /b 1
"%PY%" src\cyber_scenarios.py readiness
exit /b %errorlevel%

:help
echo.
echo Usage:  .\run ^<command^>
echo.
echo   setup      create .venv if missing + install requirements (once)
echo   validate   check config\network.json  (or:  .\run validate path\to\file.json)
echo   twin       build and print the digital twin
echo   test       run all tests
echo   graph      export the network and firewall decisions to JSON
echo   security   export the network security state to JSON
echo   handoff    export Cyber deliverables from existing logs
echo   replay     export the offline scenario fixtures
echo   readiness  report fixture, recorded, and lab-marked scenario coverage
echo   generate   generate logs, replay fixtures, and export Cyber reports
echo.
exit /b 0
