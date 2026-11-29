# -*- coding: utf-8 -*-
"""ROP 实验一键运行 / 测试菜单（Windows 侧运行，自动调用 WSL）。"""
import subprocess

DISTRO = 'Ubuntu-24.04'
EXP_DIR = '/mnt/d/EX2A/exploits'
LAB_ROOT = '/root/rop_lab'

EXPERIMENTS = [
    ('1', 'ret2text',    'ret2text',    'ret2text    - 跳转程序内 system("/bin/sh")'),
    ('2', 'ret2syscall', 'ret2syscall', 'ret2syscall - int 0x80 系统调用触发 execve'),
    ('3', 'ret2libc1',   'ret2libc1',   'ret2libc1   - system@plt + 程序内 /bin/sh'),
    ('4', 'ret2libc3',   'ret2libc3',   'ret2libc3   - GOT 泄露 + libc 基址定位'),
    ('5', 'level5',      'level5',      'level5      - ret2csu 中级 ROP（CTF Wiki 中级 ROP）'),
]

SUCCESS = {
    'ret2text': 'PWNED_RET2TEXT',
    'ret2syscall': 'PWNED_RET2SYSCALL',
    'ret2libc1': 'PWNED_RET2LIBC1',
    'ret2libc3': 'PWNED_RET2LIBC3',
    'level5': 'PWNED_LEVEL5',
}


def line(ch='=', n=64):
    print(ch * n)


def run_bash(cmd):
    try:
        result = subprocess.run(
            ['wsl', '-d', DISTRO, '-u', 'root', '-e', 'bash', '-lc', cmd]
        )
        if result.returncode != 0:
            print('[!] WSL 命令退出码：%s' % result.returncode)
        return result.returncode
    except FileNotFoundError:
        print('[!] 找不到 wsl.exe，请确认 WSL 已安装。')
        return -1


def run_one(exp, interactive=False):
    key, name, directory, desc = exp
    line()
    print('运行实验：%s%s' % (desc, '（交互模式）' if interactive else ''))
    line()
    cmd = 'cd %s/%s && python3 %s/exploit_%s.py' % (LAB_ROOT, directory, EXP_DIR, name)
    if interactive:
        cmd += ' --interactive'
    code = run_bash(cmd)
    if code == 0:
        if interactive:
            print('[OK] %s 交互 shell 已退出。' % name)
        else:
            print('[OK] %s 执行完毕，请确认输出中出现 %s 与 uid=0(root)。' % (name, SUCCESS[name]))
    else:
        print('[FAIL] %s 未正常结束。' % name)


def show_menu():
    print()
    line('#')
    print('#   ROP 攻击实验 —— 一键运行 / 测试菜单')
    line('#')
    for key, name, directory, desc in EXPERIMENTS:
        print('  [%s] %s' % (key, desc))
        print('  [I%s] 同上，但进入交互 shell（手动输命令，输 exit 退出）' % key)
    print('  [A] 运行全部 5 个实验')
    print('  [C] 查看 checksec 保护机制')
    print('  [G] 核对 gadget（ret2syscall / level5）')
    print('  [Q] 退出')
    print()


def main():
    while True:
        show_menu()
        choice = input('请输入选项：').strip()
        if choice.upper().startswith('I') and choice[1:] in [e[0] for e in EXPERIMENTS]:
            exp = next(e for e in EXPERIMENTS if e[0] == choice[1:])
            run_one(exp, interactive=True)
        elif choice in [e[0] for e in EXPERIMENTS]:
            exp = next(e for e in EXPERIMENTS if e[0] == choice)
            run_one(exp)
        elif choice.upper() == 'A':
            for exp in EXPERIMENTS:
                run_one(exp)
        elif choice.upper() == 'C':
            line()
            print('保护机制（checksec 实测记录）')
            line()
            run_bash('cat /mnt/d/EX2A/lab/checksec.txt')
        elif choice.upper() == 'G':
            line()
            print('ret2syscall gadget')
            line()
            run_bash('ROPgadget --binary /root/rop_lab/ret2syscall/rop --only "pop|ret|int" | grep -E "0x080bb196|0x0806eb90|0x08049421"')
            line()
            print('level5 __libc_csu_init gadget')
            line()
            run_bash('objdump -d /root/rop_lab/level5/level5 | sed -n "/<__libc_csu_init>:/,/^$/p"')
        elif choice.upper() == 'Q':
            print('已退出。')
            break
        else:
            print('无效选项，请重新输入。')
        input('\n按回车继续...')


if __name__ == '__main__':
    main()
