@echo off
setlocal
if "%LTK_PYTHON%"=="" set "LTK_PYTHON=python"
"%LTK_PYTHON%" -u "%~dp0wadalign_worker.py" host %*
