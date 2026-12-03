@echo off
chcp 936 >nul
setlocal enabledelayedexpansion
title Delete^& DNS Filter 一键安装
set "ZIP=dns-filter-v1.0.0.zip"
cd /d "%~dp0"

echo ============================================
echo    Delete^& DNS Filter  一键安装
echo ============================================
echo.

where adb >nul 2>nul
if errorlevel 1 (
  echo [x] 没找到 adb，请安装 platform-tools 并加入 PATH
  pause & exit /b 1
)

set "DEV="
for /f "skip=1 tokens=1" %%d in ('adb devices') do (
  if not "%%d"=="" if "!DEV!"=="" set "DEV=%%d"
)
if "!DEV!"=="" (
  echo [x] 没检测到设备，请开启 USB 调试并授权
  pause & exit /b 1
)
echo [*] 设备：!DEV!

if not exist "%ZIP%" (
  echo [x] 找不到 %ZIP%，请把它和本脚本放在同一目录
  pause & exit /b 1
)

echo [*] 推送到手机 ...
adb push "%ZIP%" /data/local/tmp/ >nul
if errorlevel 1 ( echo [x] 推送失败 & pause & exit /b 1 )

echo [*] 开始安装 ...
adb shell "su -c 'if command -v magisk >/dev/null 2>&1; then magisk --install-module /data/local/tmp/%ZIP%; elif command -v ksud >/dev/null 2>&1; then ksud module install /data/local/tmp/%ZIP%; else echo NOROOT; fi'"

echo.
echo [i] 安装完成。首次使用需重启一次才能拉起 DNS 服务。
choice /c YN /m "现在重启手机吗"
if errorlevel 2 goto done
adb reboot
goto done

:done
echo.
echo 完成。重启后到 KernelSU 模块页点本模块即可打开 WebUI。
pause
