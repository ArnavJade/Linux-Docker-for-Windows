//! Code or data? Outside the functions that a file tells of (`functions.rs`) the bytes may be
//! a table that only decodes as instructions: constants of assembler code, GHC's info tables,
//! a file of another kind. A patch there changes the data, so `Judge` wants evidence that a
//! system call or a use of thread-local storage is one: ordinary instructions around it, and
//! one that loads the call's number or the variable's offset. Measured on the programs of 30
//! images: of 15656 system calls in known functions it takes every one; of 213000 places in
//! .NET's DLLs that decode as `fs:` none, and of 2700 as `syscall` 5 (F134).
//! A use of `fs:` that is not taken costs a fault now and then (rewrite.rs).
use iced_x86::{Code, CpuidFeature, FlowControl, Instruction, Mnemonic, OpKind, Register};

/// An offset from the thread pointer that is written into the instruction is smaller.
const TLS: i64 = 0x1_0000;
/// How many instructions may be between a load and its use.
const FAR: u64 = 48;
/// So many on each side must be ordinary.
const BEFORE: u64 = 5;
const AFTER: u8 = 3;

/// Compilers do not write this into programs.
pub(crate) fn odd(i: &Instruction) -> bool {
    use Mnemonic as M;
    match i.mnemonic() {
        M::Hlt => return false, // musl's abort
        M::Int => return i.immediate8() != 3,
        M::Pushf | M::Pushfq | M::Popf | M::Popfq | M::Enter | M::Iret | M::Iretd | M::Iretq => {
            return true;
        }
        M::Retf | M::Int1 | M::Xlatb | M::Sldt | M::Str | M::Verr | M::Verw | M::Lar | M::Lsl => {
            return true;
        }
        M::Lahf | M::Sahf | M::Cmc | M::Clc | M::Stc | M::Std | M::Loop | M::Loope | M::Loopne => {
            return true;
        }
        M::Jrcxz | M::Jecxz | M::Lss | M::Lfs | M::Lgs => return true,
        _ => {}
    }
    let memory = i.op_count() > 0 && i.op0_kind() == OpKind::Memory;
    match i.code() {
        // zeroes are `add [rax], al`
        Code::Add_rm8_r8 | Code::Adc_rm8_r8 | Code::Sbb_rm8_r8 if memory => return true,
        Code::Xchg_r32_EAX | Code::Xchg_r64_RAX if i.op0_register() != i.op1_register() => {
            return true;
        }
        _ => {}
    }
    let mut regs = (0..i.op_count()).filter(|&k| i.op_kind(k) == OpKind::Register);
    i.is_invalid()
        || i.is_privileged()
        || i.is_jmp_far_indirect()
        || i.is_call_far_indirect()
        || i.is_string_instruction() && !i.has_rep_prefix() && !i.has_repne_prefix()
        || regs.any(|k| i.op_register(k).is_segment_register())
        || i.cpuid_features().contains(&CpuidFeature::FPU)
        || i.mnemonic() != M::Nop
            && (matches!(i.segment_prefix(), Register::CS | Register::ES)
                || i.segment_prefix() == Register::GS && !in_teb(i))
}

/// `gs:[number]` as Windows programs have it, or `gs:[index*8 + number]` (TlsGetValue).
fn in_teb(i: &Instruction) -> bool {
    i.memory_segment() == Register::GS
        && i.memory_base() == Register::None
        && i.memory_displacement64() < 0x2000
}

/// Code does not simply go on behind it.
pub(crate) fn ends(i: &Instruction) -> bool {
    use FlowControl::*;
    let f = i.flow_control();
    matches!(
        f,
        Return | UnconditionalBranch | IndirectBranch | Interrupt | Exception
    )
}

fn is_reg(i: &Instruction, k: u32, r: Register) -> bool {
    i.op_kind(k) == OpKind::Register && i.op_register(k).full_register() == r
}

/// Puts what may be the number of a system call into rax.
pub(crate) fn loads_number(i: &Instruction) -> bool {
    use Code::*;
    i.op_count() > 1
        && is_reg(i, 0, Register::RAX)
        && match i.code() {
            Mov_r32_imm32 | Mov_rm32_imm32 | Mov_rm64_imm32 => i.immediate(1) < 1024,
            Mov_r64_rm64 | Mov_rm64_r64 | Mov_r32_rm32 | Mov_rm32_r32 => true,
            Lea_r64_m | Movsxd_r64_rm32 => true,
            Xor_rm32_r32 | Xor_r32_rm32 => is_reg(i, 1, Register::RAX),
            _ => false,
        }
}

/// Looks at the result of a system call.
fn uses_result(i: &Instruction) -> bool {
    use Code::*;
    let rax = |k| is_reg(i, k, Register::RAX);
    match i.code() {
        Test_rm64_r64 | Test_rm32_r32 => rax(0) && rax(1),
        // a negative error
        Cmp_RAX_imm32 | Cmp_EAX_imm32 => (-5000..0).contains(&(i.immediate(1) as i32)),
        Cmp_rm64_imm8 | Cmp_rm32_imm8 | Neg_rm64 | Neg_rm32 => rax(0),
        Mov_rm64_r64 | Mov_rm32_r32 | Mov_r64_rm64 | Mov_r32_rm32 => rax(1),
        _ => false,
    }
}

/// The register that gets the offset of a thread-local variable, if this may be that.
fn loads_offset(i: &Instruction) -> Option<Register> {
    let hit = match i.code() {
        Code::Mov_rm64_imm32 => true,
        Code::Mov_r64_rm64 => i.is_ip_rel_memory_operand(),
        _ => false,
    };
    (hit && i.op0_kind() == OpKind::Register).then(|| i.op0_register())
}

/// Looks at a run of instructions, one after the other.
#[derive(Default)]
pub struct Judge {
    /// Instructions so far; the others are this count when it was seen, 0 = not yet.
    now: u64,
    odd: u64,
    end: u64,
    number: u64,
    popped: u64,
    offsets: [u64; 16],
    /// Sites whose surroundings are fine so far: whose, how many instructions are still
    /// looked at, and whether what was seen is enough.
    open: Vec<(usize, u8, bool)>,
}

impl Judge {
    /// The next instruction. `site`: it may have to be patched, and this is its name. `found`
    /// gets the names of those that are code.
    pub fn next(&mut self, i: &Instruction, site: Option<usize>, mut found: impl FnMut(usize)) {
        if i.mnemonic() == Mnemonic::Wait {
            // Plex's compiler puts one behind each system call and `lock`: it is no evidence
            // for data, and being a single byte none for code
            return;
        }
        self.now += 1;
        let now = self.now;
        let odd = odd(i);
        let end = !odd && ends(i); // what is no instruction ends nothing
        self.open.retain_mut(|(name, left, enough)| {
            *left -= 1;
            *enough |= *left >= AFTER - 2 && uses_result(i);
            let done = end || *left == 0;
            if done && *enough && !odd {
                found(*name);
            }
            !done && !odd
        });
        if let Some(name) = site {
            let near = |at: u64, n: u64| at != 0 && now - at <= n;
            if i.code() == Code::Syscall {
                if !(near(self.odd, BEFORE) && self.odd > self.end) {
                    let number = near(self.number, FAR) || near(self.popped, BEFORE);
                    self.open.push((name, AFTER, number));
                }
            } else if in_teb(i) {
                found(name);
            } else if i.memory_index() != Register::None
                || i.memory_segment() == Register::GS && i.memory_base() == Register::None
            {
                // no compiler writes it
            } else if i.memory_base() == Register::None {
                if (-TLS..TLS).contains(&(i.memory_displacement64() as i64)) {
                    found(name); // 7 bytes say so
                }
            } else if near(self.offsets[i.memory_base().number()], FAR)
                && !(near(self.odd, BEFORE) && self.odd > self.end)
            {
                self.open.push((name, AFTER, true));
            }
        }
        if odd {
            self.odd = now;
        }
        if end {
            self.end = now;
        }
        if loads_number(i) {
            self.number = now;
        }
        if i.code() == Code::Pop_r64 && i.op0_register() == Register::RAX {
            self.popped = now;
        }
        if let Some(r) = loads_offset(i) {
            self.offsets[r.number()] = now;
        }
    }

    /// Nothing follows.
    pub fn finish(self, mut found: impl FnMut(usize)) {
        let enough = self.open.iter().filter(|o| o.2);
        enough.for_each(|o| found(o.0));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::{Decoder, DecoderOptions};

    /// The offsets of the sites in `code` that are taken for code.
    fn taken(code: &[u8]) -> Vec<usize> {
        let (mut j, mut out) = (Judge::default(), vec![]);
        for i in Decoder::with_ip(64, code, 0, DecoderOptions::NONE) {
            let site = i.code() == Code::Syscall || crate::rewrite::is_fs_site(&i);
            j.next(&i, site.then_some(i.ip() as usize), |s| out.push(s));
        }
        j.finish(|s| out.push(s));
        out
    }

    #[test]
    fn code_is_told_from_data() {
        // mov eax, 39; syscall; ret | push 0x49; pop rax; syscall; test rax, rax
        assert_eq!(taken(&[0xB8, 39, 0, 0, 0, 0x0F, 5, 0xC3]), [5]);
        assert_eq!(taken(&[0x6A, 0x49, 0x58, 0x0F, 5, 0x48, 0x85, 0xC0]), [3]);
        // Go's Syscall6: nothing in front that loads rax, but cmp rax, -4095 behind it
        let go = [0x48, 0x89, 0xF2, 0x0F, 5, 0x48, 0x3D, 1, 0xF0, 0xFF, 0xFF];
        assert_eq!(taken(&go), [3]);
        // Plex's musl: mov eax, 231; syscall; fwait; mov edx, 1; ret
        let plex = [0xB8, 231, 0, 0, 0, 0x0F, 5, 0x9B, 0xBA, 1, 0, 0, 0, 0xC3];
        assert_eq!(taken(&plex), [5]);
        // but it does not count: zeroes behind it
        assert_eq!(
            taken(&[0xB8, 1, 0, 0, 0, 0x0F, 5, 0x9B, 0x9B, 0x9B, 0, 0, 0, 0]),
            []
        );
        // no number; one that no call has
        assert_eq!(taken(&[0x48, 0x89, 0xF2, 0x0F, 5, 0xC3]), []);
        assert_eq!(taken(&[0xB8, 0, 0, 1, 0, 0x0F, 5, 0xC3]), []);
        // zeroes beside it, in front and behind
        assert_eq!(taken(&[0xB8, 1, 0, 0, 0, 0, 0, 0x0F, 5, 0xC3]), []);
        assert_eq!(taken(&[0xB8, 1, 0, 0, 0, 0x0F, 5, 0, 0, 0, 0]), []);
        // a table that ends in what would end code, too: iret
        assert_eq!(taken(&[0xB8, 1, 0, 0, 0, 0, 0, 0xCF, 0x0F, 5, 0xC3]), []);
        // but they do not matter behind a ret, nor in front of one: int3s, too
        assert_eq!(
            taken(&[0, 0, 0xC3, 0xB8, 1, 0, 0, 0, 0x0F, 5, 0xC3, 0, 0]),
            [8]
        );

        // mov rax, fs:[0x28]; mov rax, fs:[0x12345678]
        let direct = |d: u32| [&[0x64, 0x48, 0x8B, 4, 0x25][..], &d.to_le_bytes()].concat();
        assert_eq!(taken(&direct(0x28)), [0]);
        assert_eq!(taken(&direct(-8i32 as u32)), [0]);
        assert_eq!(taken(&direct(0x1234_5678)), []);
        // mov rax, gs:[0x30]; mov rax, gs:[rcx*8+0x1480] (TlsGetValue) | far out of a TEB
        let teb = |sib: u8, d: u32| [&[0x65, 0x48, 0x8B, 4, sib][..], &d.to_le_bytes()].concat();
        assert_eq!(taken(&teb(0x25, 0x30)), [0]);
        assert_eq!(taken(&teb(0xCD, 0x1480)), [0]);
        assert_eq!(taken(&teb(0x25, 0x1234_5678)), []);
        // mov rax, [rip+1]; nop; mov ecx, fs:[rax] | mov r14, -8; mov r14, fs:[r14]
        let ie = [0x48, 0x8B, 5, 1, 0, 0, 0, 0x90, 0x64, 0x8B, 8, 0xC3];
        assert_eq!(taken(&ie), [8]);
        let go = [
            0x49, 0xC7, 0xC6, 0xF8, 0xFF, 0xFF, 0xFF, 0x64, 0x4D, 0x8B, 0x36,
        ];
        assert_eq!(taken(&go), [7]);
        // another register; no offset at all; metadata of a .NET DLL
        let mut other = ie;
        other[10] = 9;
        assert_eq!(taken(&other), []);
        assert_eq!(taken(&ie[7..]), []);
        assert_eq!(taken(&[0, 6, 0x64, 0, 0x0E, 1, 0x64, 0, 0x28, 2]), []);
    }
}
