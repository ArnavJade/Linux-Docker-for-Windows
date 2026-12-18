//! Last-chance crash reporter: prints the faulting address as `module+offset`
//! so it can be symbolized with `llvm-nm`/`llvm-objdump` (see HANDOFF.md).
use windows_sys::Win32::Foundation::{
    EXCEPTION_ACCESS_VIOLATION, EXCEPTION_ILLEGAL_INSTRUCTION, EXCEPTION_STACK_OVERFLOW,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    EXCEPTION_POINTERS, SetUnhandledExceptionFilter,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;

unsafe extern "system" fn report(info: *const EXCEPTION_POINTERS) -> i32 {
    // SAFETY: the OS passes valid exception pointers to an unhandled-exception filter.
    let (rec, ctx) = unsafe { (&*(*info).ExceptionRecord, &*(*info).ContextRecord) };
    let base = unsafe { GetModuleHandleW(std::ptr::null()) } as u64;
    let code = rec.ExceptionCode;
    let what = match code {
        EXCEPTION_ACCESS_VIOLATION => "access violation",
        EXCEPTION_ILLEGAL_INSTRUCTION => "illegal instruction",
        EXCEPTION_STACK_OVERFLOW => "stack overflow",
        _ => "exception",
    };
    let rip = ctx.Rip;
    eprintln!(
        "winlinux: fatal {what} {code:#x} at rip={rip:#x} (exe+{:#x}) rsp={:#x} info=[{:#x}, {:#x}]",
        rip.wrapping_sub(base),
        ctx.Rsp,
        rec.ExceptionInformation[0],
        rec.ExceptionInformation[1]
    );
    0 // EXCEPTION_CONTINUE_SEARCH: let the process die with the original code
}

pub fn install() {
    // SAFETY: registering a process-wide filter function with the expected signature.
    unsafe { SetUnhandledExceptionFilter(Some(report)) };
}
