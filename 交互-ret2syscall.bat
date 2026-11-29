@echo off
chcp 65001 >nul
title Interactive Shell - ret2syscall
cd /d D:\EX2A
echo ============================================
echo   ret2syscall  interactive shell
echo   type commands; type 'exit' to quit
echo ============================================
echo.
wsl -d Ubuntu-24.04 -u root -e bash -lc "cd /root/rop_lab/ret2syscall && python3 /mnt/d/EX2A/exploits/exploit_ret2syscall.py --interactive"
echo.
echo shell exited.
pause
