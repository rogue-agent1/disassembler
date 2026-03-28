#!/usr/bin/env python3
"""disassembler - Simple x86-64 disassembler."""
import argparse, struct, sys

# Common x86-64 opcodes (simplified)
OPCODES = {
    0x90: ("nop", 0), 0xCC: ("int3", 0), 0xC3: ("ret", 0), 0xC9: ("leave", 0),
    0xF4: ("hlt", 0), 0x50: ("push rax", 0), 0x51: ("push rcx", 0),
    0x52: ("push rdx", 0), 0x53: ("push rbx", 0), 0x54: ("push rsp", 0),
    0x55: ("push rbp", 0), 0x56: ("push rsi", 0), 0x57: ("push rdi", 0),
    0x58: ("pop rax", 0), 0x59: ("pop rcx", 0), 0x5A: ("pop rdx", 0),
    0x5B: ("pop rbx", 0), 0x5C: ("pop rsp", 0), 0x5D: ("pop rbp", 0),
}

REGS64 = ["rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi"]
REGS32 = ["eax","ecx","edx","ebx","esp","ebp","esi","edi"]

def disasm(data, base=0, max_insns=100):
    i = 0; count = 0
    while i < len(data) and count < max_insns:
        addr = base + i; b = data[i]
        if b in OPCODES:
            mnemonic, extra = OPCODES[b]
            print(f"  {addr:08x}:  {b:02x}{'':20s}  {mnemonic}")
            i += 1 + extra
        elif b == 0xEB:  # jmp short
            off = struct.unpack_from("b", data, i+1)[0]
            target = addr + 2 + off
            print(f"  {addr:08x}:  {data[i]:02x} {data[i+1]:02x}{'':16s}  jmp 0x{target:x}")
            i += 2
        elif b == 0xE8:  # call rel32
            off = struct.unpack_from("<i", data, i+1)[0]
            target = addr + 5 + off
            print(f"  {addr:08x}:  e8 {data[i+1]:02x} {data[i+2]:02x} {data[i+3]:02x} {data[i+4]:02x}{'':4s}  call 0x{target:x}")
            i += 5
        elif b == 0xE9:  # jmp rel32
            off = struct.unpack_from("<i", data, i+1)[0]
            target = addr + 5 + off
            print(f"  {addr:08x}:  e9 ...{'':12s}  jmp 0x{target:x}")
            i += 5
        elif b == 0xB8 + 0 <= b <= 0xBF:  # mov reg, imm32
            if i + 5 <= len(data):
                reg = REGS32[b - 0xB8] if b >= 0xB8 else "?"
                imm = struct.unpack_from("<I", data, i+1)[0]
                print(f"  {addr:08x}:  {b:02x} ...{'':12s}  mov {reg}, 0x{imm:x}")
                i += 5
            else: i += 1
        elif b == 0x48:  # REX.W prefix
            if i+1 < len(data):
                next_b = data[i+1]
                if next_b == 0x89 and i+2 < len(data):  # mov r/m64, r64
                    modrm = data[i+2]
                    reg = REGS64[(modrm >> 3) & 7]
                    rm = REGS64[modrm & 7]
                    print(f"  {addr:08x}:  48 89 {modrm:02x}{'':12s}  mov {rm}, {reg}")
                    i += 3
                elif next_b == 0x8B and i+2 < len(data):  # mov r64, r/m64
                    modrm = data[i+2]
                    reg = REGS64[(modrm >> 3) & 7]
                    rm = REGS64[modrm & 7]
                    print(f"  {addr:08x}:  48 8b {modrm:02x}{'':12s}  mov {reg}, {rm}")
                    i += 3
                else:
                    print(f"  {addr:08x}:  48 {next_b:02x}{'':16s}  REX.W ??")
                    i += 2
            else: i += 1
        else:
            print(f"  {addr:08x}:  {b:02x}{'':20s}  db 0x{b:02x}")
            i += 1
        count += 1

def main():
    p = argparse.ArgumentParser(description="x86-64 disassembler")
    p.add_argument("file")
    p.add_argument("-o","--offset", type=lambda x: int(x,0), default=0)
    p.add_argument("-n","--count", type=int, default=50)
    p.add_argument("-b","--base", type=lambda x: int(x,0), default=0)
    a = p.parse_args()
    with open(a.file, "rb") as f:
        f.seek(a.offset); data = f.read(a.count * 15)
    disasm(data, a.base + a.offset, a.count)

if __name__ == "__main__": main()
