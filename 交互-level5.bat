@echo off
chcp 65001 >nul
title Interactive Shell - level5 ret2csu
cd /d D:\EX2A
echo ============================================
echo   level5 (ret2csu)  interactive shell
echo   type commands; type 'exit' to quit
echo ============================================
echo.
wsl -d Ubuntu-24.04 -u root -e bash -lc "cd /root/rop_lab/level5 && python3 /mnt/d/EX2A/exploits/exploit_level5.py --interactive"
echo.
echo shell exited.
pause
