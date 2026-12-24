//! Forms for the integer instructions that are more than a line or two: divide, bit
//! operations, DC ZVA, acquire/release and the exclusives.
use super::*;

const EXCL_ADDR: i32 = offset_of!(Regs, excl_addr) as i32;
const EXCL_LEN: i32 = offset_of!(Regs, excl_len) as i32;
const EXCL_VAL: i32 = offset_of!(Regs, excl_val) as i32;

impl Block<'_> {
    /// The address of an exclusive or acquire/release access into rax; `exec` raises the
    /// fault of a misaligned one.
    fn aligned(&mut self, i: &Insn) {
        self.a.load(true, RAX, x(i.rn));
        if i.size > 1 {
            self.a.put(&[0xA8, i.size - 1]); // test al, imm8
            self.slow_if(NOT_ZERO);
        }
    }

    /// False: `exec` has to do it.
    pub(super) fn integer(&mut self, i: &Insn, pc: u64) -> bool {
        let sf = i.sf;
        match i.op {
            // x86 traps on both cases that ARM defines
            Op::Udiv | Op::Sdiv => {
                let a = &mut self.a;
                a.load(sf, RAX, x(i.rn));
                a.load(sf, RCX, x(i.rm));
                a.reg(sf, &[0x85], RCX, RCX); // test
                let zero = a.jcc(ZERO);
                let mut done = Vec::new();
                if i.op == Op::Udiv {
                    a.alu(false, XOR, RDX, RDX);
                    a.reg(sf, &[0xF7], 6, RCX); // div
                } else {
                    a.alu_imm(sf, CMP, RCX, -1);
                    let other = a.jcc(NOT_ZERO);
                    a.reg(sf, &[0xF7], 3, RAX); // neg: the least number stays itself
                    done.push(a.jmp());
                    a.land(other);
                    if sf {
                        a.put(&[0x48]);
                    }
                    a.put(&[0x99]); // cqo, cdq
                    a.reg(sf, &[0xF7], 7, RCX); // idiv
                }
                done.push(a.jmp());
                a.land(zero);
                a.alu(false, XOR, RAX, RAX);
                for p in done {
                    a.land(p);
                }
                a.store(true, x(i.rd), RAX);
            }
            Op::Clz => {
                let a = &mut self.a;
                let top = if sf { 63 } else { 31 };
                // what bsr finds for zero, such that the xor gives the width
                a.imm(RCX, 2 * top + 1);
                a.mem(sf, &[0x0F, 0xBD], RAX, R15, x(i.rn)); // bsr
                a.reg(sf, &[0x0F, 0x44], RAX, RCX); // cmovz
                a.alu_imm(false, XOR, RAX, top as i32);
                a.store(true, x(i.rd), RAX);
            }
            Op::Rbit | Op::Rev16 | Op::Rev32 | Op::Rev64 => {
                let a = &mut self.a;
                a.load(sf, RAX, x(i.rn));
                // swaps neighbouring fields of `n` bits
                let swap = |a: &mut Asm, n: u32, mask: u64| {
                    a.mov(sf, RCX, RAX);
                    a.shift(sf, SHR, RCX, n);
                    a.imm(RDX, mask);
                    a.alu(sf, AND, RCX, RDX);
                    a.alu(sf, AND, RAX, RDX);
                    a.shift(sf, SHL, RAX, n);
                    a.alu(sf, OR, RAX, RCX);
                };
                if i.op == Op::Rev16 {
                    swap(a, 8, 0x00ff_00ff_00ff_00ff);
                } else {
                    a.rex(sf, 0, RAX);
                    a.put(&[0x0F, 0xC8]); // bswap
                }
                if i.op == Op::Rev32 && sf {
                    a.shift(true, ROR, RAX, 32);
                }
                if i.op == Op::Rbit {
                    swap(a, 4, 0x0f0f_0f0f_0f0f_0f0f);
                    swap(a, 2, 0x3333_3333_3333_3333);
                    swap(a, 1, 0x5555_5555_5555_5555);
                }
                a.store(true, x(i.rd), RAX);
            }
            Op::DcZva => {
                self.a.load(true, RAX, x(i.rn));
                self.a.alu_imm(true, AND, RAX, -64);
                self.a.alu(false, XOR, RDX, RDX);
                for k in 0..8 {
                    self.write(pc, RDX, 8 * k, 8);
                }
            }
            Op::Clrex => {
                self.a.mem(false, &[0xC7], 0, R15, EXCL_LEN);
                self.a.imm32(0);
            }
            Op::Ldar => {
                self.aligned(i);
                self.read(pc, RDX, 0, i.size, false, true);
                self.a.store(true, x(i.rd), RDX);
            }
            Op::Stlr => {
                self.aligned(i);
                self.a.load(true, RDX, x(i.rd));
                self.write(pc, RDX, 0, i.size);
                self.a.put(&[0x0F, 0xAE, 0xF0]); // mfence
            }
            Op::Ldxr => {
                self.aligned(i);
                self.read(pc, RDX, 0, i.size, false, true);
                self.a.store(true, EXCL_ADDR, RAX);
                self.a.store(true, EXCL_VAL, RDX);
                self.a.mem(true, &[0xC7], 0, R15, EXCL_VAL + 8);
                self.a.imm32(0);
                self.a.mem(false, &[0xC7], 0, R15, EXCL_LEN);
                self.a.imm32(i.size as u32);
                self.a.store(true, x(i.rd), RDX);
            }
            Op::Stxr => {
                self.aligned(i);
                self.a.mem(false, &[0x83], CMP, R15, EXCL_LEN);
                self.a.put(&[i.size]);
                let open = self.a.jcc(NOT_ZERO);
                self.a.mem(true, &[0x39], RAX, R15, EXCL_ADDR);
                let other = self.a.jcc(NOT_ZERO);
                let a = &mut self.a;
                a.mov(true, RCX, RAX);
                a.load(true, RAX, EXCL_VAL);
                a.load(true, RDX, x(i.rd));
                a.mem(false, &[0xC7], 0, R15, EXCL_LEN);
                a.imm32(0);
                if i.size == 2 {
                    a.put(&[0x66]);
                }
                a.put(&[0xF0]); // lock cmpxchg [rcx], rdx
                let op = if i.size == 1 { 0xB0 } else { 0xB1 };
                a.in_memory(i.size == 8, &[0x0F, op], RDX, RCX, 0);
                self.marked(pc);
                let a = &mut self.a;
                a.put(&[0x0F, 0x95, 0xC0]); // setnz al
                let done = a.jmp();
                a.land(open);
                a.land(other);
                a.mem(false, &[0xC7], 0, R15, EXCL_LEN);
                a.imm32(0);
                a.put(&[0xB0, 0x01]); // mov al, 1
                a.land(done);
                a.put(&[0x0F, 0xB6, 0xC0]); // movzx eax, al
                a.store(true, x(i.rm), RAX);
            }
            _ => return false,
        }
        true
    }
}
