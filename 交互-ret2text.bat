@echo off
chcp 65001 >nul
title Interactive Shell - ret2text
cd /d D:\EX2A
echo ============================================
echo   ret2text  interactive shell
echo   type commands; type 'exit' to quit
echo ============================================
echo.
wsl -d Ubuntu-24.04 -u root -e bash -lc "cd /root/rop_lab/ret2text && python3 /mnt/d/EX2A/exploits/exploit_ret2text.py --interactive"
echo.
echo shell exited.
pause
