@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"
echo ============================================
echo   SEU 素质讲座抢座助手
echo ============================================
where python >nul 2>nul
if errorlevel 1 goto no_python

python -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul
if errorlevel 1 goto invalid_python

python -c "import fastapi, uvicorn, requests, playwright, ddddocr; from Crypto.Cipher import PKCS1_v1_5; from Crypto.PublicKey import RSA" >nul 2>nul
if not errorlevel 1 goto launch

echo [*] 正在安装依赖,约1-2分钟,需联网...
python -m pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple
if errorlevel 1 goto install_failed

:launch
echo [*] 正在启动本地服务与持久化浏览器: http://127.0.0.1:8787
echo [*] 使用期间请保持此窗口打开,按 Ctrl+C 停止服务。
python -m uvicorn app:app --host 127.0.0.1 --port 8787
set "SEU_EXIT_CODE=%errorlevel%"
echo.
if not "%SEU_EXIT_CODE%"=="0" echo [!] 服务启动失败或异常退出,错误代码: %SEU_EXIT_CODE%。请查看上方错误信息。
pause
exit /b %SEU_EXIT_CODE%

:no_python
echo [!] 未检测到 Python,请先安装 Python 3.10+ 并勾选 "Add Python to PATH"。
goto failed

:invalid_python
echo [!] Python 无法运行或版本低于 3.10,请检查 Python 安装和 PATH。
goto failed

:install_failed
echo [!] 依赖安装失败,请查看上方错误信息,检查网络后重试。
goto failed

:failed
echo.
pause
exit /b 1
