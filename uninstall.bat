@echo off
chcp 936 >nul
setlocal enabledelayedexpansion
title Delete^& DNS Filter 卸载
cd /d "%~dp0"

echo ============================================
echo    Delete^& DNS Filter  卸载
echo ============================================
echo.

where adb >nul 2>nul
if errorlevel 1 ( echo [x] 没找到 adb & pause & exit /b 1 )

set "DEV="
for /f "skip=1 tokens=1" %%d in ('adb devices') do (
  if not "%%d"=="" if "!DEV!"=="" set "DEV=%%d"
)
if "!DEV!"=="" ( echo [x] 没检测到设备 & pause & exit /b 1 )
echo [*] 设备：!DEV!

echo [*] 停止服务并清理自己的 nft 规则 ...
adb shell "su -c 'if [ -f /data/adb/modules/dns-filter/uninstall.sh ]; then sh /data/adb/modules/dns-filter/uninstall.sh; fi'"

echo [*] 移除模块目录 ...
adb shell "su -c 'rm -rf /data/adb/modules/dns-filter /data/adb/modules_update/dns-filter'"

echo.
echo [i] 已移除。用户配置保留在 /data/adb/dns-filter
echo     想彻底清除：su -c "rm -rf /data/adb/dns-filter"
choice /c YN /m "现在重启手机吗"
if errorlevel 2 goto done
adb reboot
goto done

:done
echo.
pause
