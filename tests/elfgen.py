#!/usr/bin/env python3
# Bộ dựng ELF tổng hợp dùng chung cho các test (check_static_tools, check_index). Không phải test: test_checks chỉ chạy check_*.py.
import struct

def elf(machine, cls, be, etype, flags, text, text_va, extra=b'', syms=()):
    """ELF tối thiểu: một LOAD chứa .text và .rodata(extra), section .text/.symtab/.strtab/.shstrtab. syms = [(tên, địa chỉ, kích thước)]."""
    E = '>' if be else '<'; c64 = cls == 64; eh = 64 if c64 else 52; ph = 56 if c64 else 32; sh = 64 if c64 else 40
    body = text + extra; strtab = b'\0' + b''.join(n.encode() + b'\0' for n, _, _ in syms)
    symtab = b'\0' * (24 if c64 else 16)
    off = 1
    for n, a, sz in syms:
        sh_ = 0 if a is None or isinstance(a, tuple) else 1; a = a[1] if isinstance(a, tuple) else (a or 0)   # None = symbol nhập khẩu (UND); ('und', địa chỉ) = UND có địa chỉ stub (MIPS)
        symtab += struct.pack(E + 'IBBHQQ', off, 2, 0, sh_, a, sz) if c64 else struct.pack(E + 'IIIBBH', off, a, sz, 2, 0, sh_)
        off += len(n) + 1
    names = [b'', b'.text', b'.symtab', b'.strtab', b'.shstrtab']; shs = b'\0'; noff = []
    for n in names[1:]: noff.append(len(shs)); shs += n + b'\0'
    o_body = eh + ph; o_sym = o_body + len(body); o_str = o_sym + len(symtab); o_shs = o_str + len(strtab); o_sh = (o_shs + len(shs) + 7) & ~7
    ident = b'\x7fELF' + bytes([2 if c64 else 1, 2 if be else 1, 1]) + b'\0' * 9
    hdr = ident + (struct.pack(E + 'HHIQQQIHHHHHH', etype, machine, 1, text_va, eh, o_sh, flags, eh, ph, 1, sh, 5, 4) if c64 else
                   struct.pack(E + 'HHIIIIIHHHHHH', etype, machine, 1, text_va, eh, o_sh, flags, eh, ph, 1, sh, 5, 4))
    ph_b = struct.pack(E + 'IIQQQQQQ', 1, 5, o_body, text_va, text_va, len(body), len(body), 0x1000) if c64 else struct.pack(E + 'IIIIIIII', 1, o_body, text_va, text_va, len(body), len(body), 5, 0x1000)
    def sec(n, ty, addr, o, sz, link=0, ent=0):
        return struct.pack(E + 'IIQQQQIIQQ', n, ty, 6, addr, o, sz, link, 0, 8, ent) if c64 else struct.pack(E + 'IIIIIIIIII', n, ty, 6, addr, o, sz, link, 0, 8, ent)
    shdr = sec(0, 0, 0, 0, 0) + sec(noff[0], 1, text_va, o_body, len(body)) + sec(noff[1], 2, 0, o_sym, len(symtab), 3, 24 if c64 else 16) + sec(noff[2], 3, 0, o_str, len(strtab)) + sec(noff[3], 3, 0, o_shs, len(shs))
    return hdr + ph_b + body + symtab + strtab + shs + b'\0' * (o_sh - o_shs - len(shs)) + shdr

be32 = lambda *w: b''.join(struct.pack('>I', x) for x in w)
