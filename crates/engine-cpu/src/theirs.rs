//! The page at `mem::WINDOWS_PAGE`, which a program thinks it has mapped, but which is and stays
//! Windows' own and can only be read. What is written to it is lost: the program finds the
//! values of the real Windows there, which mean the same.
use crate::GuestRegs;
use crate::mem::{GuestMemory, PAGE, THEIRS, WINDOWS_PAGE};
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess,
    OpKind,
};

/// Is [addr, addr+len) in the page, and does the program think that it is its own? What a system
/// call puts there is lost too.
pub fn covers(mem: &GuestMemory, addr: u64, len: usize) -> bool {
    let end = addr.saturating_add(len as u64);
    (WINDOWS_PAGE..WINDOWS_PAGE + PAGE).contains(&addr)
        && end <= WINDOWS_PAGE + PAGE
        && (mem.vma_at(addr)).is_some_and(|(_, v)| v.flags & THEIRS != 0)
}

/// The guest wanted to write to `addr`. If that is in the page, its registers are as if it had;
/// false: a fault like others.
pub fn skip_write(mem: &GuestMemory, addr: u64, regs: &mut GuestRegs) -> bool {
    if !covers(mem, addr, 1) {
        return false;
    }
    let mut code = [0u8; 15];
    // SAFETY: into a local of that size; a fault makes it say no.
    if !unsafe { crate::cpu::copy_guest(code.as_mut_ptr(), regs.rip as *const u8, code.len()) } {
        return false;
    }
    let i = Decoder::with_ip(64, &code, regs.rip, DecoderOptions::NONE).decode();
    let done = past(&i, regs);
    if done {
        regs.rip = i.next_ip();
    }
    done
}

/// Does what `i` does besides writing to memory.
/// shortcut: flags stay as they are, and what also gives a register something new (xadd, xchg)
/// is refused.
fn past(i: &Instruction, regs: &mut GuestRegs) -> bool {
    if i.is_invalid() || i.flow_control() != FlowControl::Next || regs.rflags & 0x400 != 0 {
        return false;
    }
    if i.is_string_instruction() {
        let size = i.memory_size().size() as u64;
        let copies = match i.mnemonic() {
            Mnemonic::Stosb | Mnemonic::Stosw | Mnemonic::Stosd | Mnemonic::Stosq => false,
            Mnemonic::Movsb | Mnemonic::Movsw | Mnemonic::Movsd | Mnemonic::Movsq => true,
            _ => return false,
        };
        let rep = i.has_rep_prefix() || i.has_repne_prefix();
        // only what is left of the page: the next one may be the guest's
        let room = (PAGE - regs.rdi % PAGE) / size;
        let n = if rep { regs.rcx } else { 1 };
        if n > room {
            return false;
        }
        regs.rdi += n * size;
        regs.rsi += if copies { n * size } else { 0 };
        regs.rcx -= if rep { n } else { 0 };
        return true;
    }
    let mut f = InstructionInfoFactory::new();
    let writes = |a| !matches!(a, OpAccess::None | OpAccess::Read | OpAccess::CondRead);
    let to_memory = i.op_count() > 0 && i.op0_kind() == OpKind::Memory;
    to_memory && !(f.info(i).used_registers().iter()).any(|r| writes(r.access()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_memory_is_left_out() {
        let run = |code: &[u8], regs: &mut GuestRegs| {
            let i = Decoder::with_ip(64, code, 0x1000, DecoderOptions::NONE).decode();
            past(&i, regs)
        };
        let mut r = GuestRegs {
            rdi: 0x7ffe_0ff0,
            rsi: 0x100,
            rcx: 2,
            ..Default::default()
        };
        assert!(run(&[0x48, 0x89, 0x07], &mut r)); // mov [rdi], rax
        assert!(run(&[0x0F, 0x11, 0x07], &mut r)); // movups [rdi], xmm0
        assert!(!run(&[0x48, 0x8B, 0x07], &mut r)); // mov rax, [rdi]
        assert!(!run(&[0xF0, 0x48, 0x0F, 0xC1, 0x07], &mut r)); // lock xadd [rdi], rax
        assert!(run(&[0xF3, 0x48, 0xA5], &mut r)); // rep movsq
        assert_eq!((r.rdi, r.rsi, r.rcx), (0x7ffe_1000, 0x110, 0));
        r.rcx = 1;
        r.rdi = 0x7ffe_0fff;
        assert!(!run(&[0xF3, 0x48, 0xA5], &mut r), "over the end");
    }
}
