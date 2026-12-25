//! What is said about a thread that faults or hangs.
use crate::{Process, guest};
use engine_abi::flags::PROT_EXEC;
use engine_cpu::ThreadCtx;

impl Process {
    /// `FILE +OFFSET`, with the offset in the file (not the address that objdump shows).
    pub(crate) fn place_of(&self, a: u64) -> Option<String> {
        let (s, v) = self.mem.vma_at(a)?;
        if let Some(base) = self.mem.windows_program(a) {
            let name = engine_cpu::userland::name(|at| guest::read_val(&self.mem, base + at).ok());
            return Some(format!("{} RVA {:#x}", name.unwrap_or_default(), a - base));
        }
        let off = v.backing.as_ref().map_or(0, |b| b.offset);
        Some(format!("{} +{:#x}", v.name, a - s + off))
    }

    /// The place, code and callers of a thread that is stopped in guest code.
    pub(crate) fn where_is(&self, ctx: &ThreadCtx) -> String {
        let rip = ctx.regs.rip;
        let place = self.place_of(rip).unwrap_or_else(|| "unmapped".into());
        let code: String = (rip..rip + 32)
            .map_while(|a| guest::read_val::<u8>(&self.mem, a).ok())
            .map(|b| format!(" {b:02x}"))
            .collect();
        let more = self.post_mortem(ctx);
        format!("computes at {rip:#x} [{place}], code{code}\n{more}")
    }

    /// What a debugger would show first of a thread that is about to end with its process:
    /// its registers, and who called.
    pub(crate) fn post_mortem(&self, ctx: &ThreadCtx) -> String {
        use std::fmt::Write;
        let r = &ctx.regs;
        let mut s = format!(
            "winlinux:   rax {:x} rbx {:x} rcx {:x} rdx {:x} rsi {:x} rdi {:x} rbp {:x} rsp {:x}\n\
             winlinux:   r8 {:x} r9 {:x} r10 {:x} r11 {:x} r12 {:x} r13 {:x} r14 {:x} r15 {:x}\n",
            r.rax,
            r.rbx,
            r.rcx,
            r.rdx,
            r.rsi,
            r.rdi,
            r.rbp,
            r.rsp, //
            r.r8,
            r.r9,
            r.r10,
            r.r11,
            r.r12,
            r.r13,
            r.r14,
            r.r15
        );
        let word = |a: u64| guest::read_val::<u64>(&self.mem, a).ok();
        // what is below belonged to those that have returned: after a wrong return, who it was
        for (what, from) in [("stack", 0), ("below the stack", -48i64), ("below", -24)] {
            let all = (from..from + if from == 0 { 12 } else { 24 }).map(|i| i * 8);
            let all = all.map_while(|o| word(r.rsp.wrapping_add_signed(o)));
            let all: Vec<String> = all.map(|w| format!("{w:x}")).collect();
            _ = writeln!(s, "winlinux:   {what}: {}", all.join(" "));
        }
        let mut by_frame = Vec::new();
        let mut fp = r.rbp;
        while by_frame.len() < 32
            && fp >= r.rsp
            && let (Some(up), Some(ret)) = (word(fp), word(fp.wrapping_add(8)))
        {
            by_frame.push(ret);
            if up <= fp {
                break;
            }
            fp = up;
        }
        // code without frame pointers: what on the stack looks like a way back
        let code = |a: u64| {
            self.mem
                .vma_at(a)
                .is_some_and(|(_, v)| v.prot & PROT_EXEC != 0)
        };
        let on_stack = (0..512).filter_map(|i| word(r.rsp.wrapping_add(i * 8)));
        let on_stack: Vec<u64> = on_stack.filter(|&a| code(a)).take(24).collect();
        for (what, list) in [("called from", by_frame), ("on the stack", on_stack)] {
            for a in list {
                let place = self.place_of(a).unwrap_or_else(|| "unmapped".into());
                _ = writeln!(s, "winlinux:   {what} {a:#x} [{place}]");
            }
        }
        s
    }
}
