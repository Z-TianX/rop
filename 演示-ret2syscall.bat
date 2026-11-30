@echo off
chcp 65001 >nul
mode con: cols=140 lines=45
title ret2syscall - 完整流程演示
cd /d D:\EX2A
cls
echo ============================================================
echo   ret2syscall  -  完整结果展示流程
echo   包含：运行 exp / 地址输出 / 进入 shell / id + ls 验证
echo   截图后按任意键关闭
echo ============================================================
echo.
echo $ python3 exploits/exploit_ret2syscall.py --demo
echo.
wsl -d Ubuntu-24.04 -u root -e bash -lc "cd /root/rop_lab/ret2syscall && python3 /mnt/d/EX2A/exploits/exploit_ret2syscall.py --demo"
echo.
echo ============================================================
echo   流程结束。以上即为完整证据链，现在可以截图。
echo ============================================================
pause
