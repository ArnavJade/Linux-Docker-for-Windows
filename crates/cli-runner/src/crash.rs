//! Last-chance crash reporter: prints the faulting address as `module+offset`
//! so it can be symbolized with `llvm-nm`/`llvm-objdump` (see HANDOFF.md).
use windows_sys::Win32::Foundation::{
    EXCEPTION_ACCESS_VIOLATION, EXCEPTION_ILLEGAL_INSTRUCTION, EXCEPTION_STACK_OVERFLOW,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    EXCEPTION_POINTERS, SetUnhandledExceptionFilter,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, TerminateProcess};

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
    // A panic in any thread ends the process, as one in the main thread does: the others would wait
    // for ever for what the thread left undone, or panic at its locks and hide the first one.
    let print = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        print(info);
        // SAFETY: ends this process; 101 is Rust's own code for a panic.
        unsafe { TerminateProcess(GetCurrentProcess(), 101) };
    }));
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_panic_in_any_thread_ends_the_process() {
        const CHILD: &str = "WINLINUX_TEST_PANIC";
        if std::env::var_os(CHILD).is_some() {
            super::install();
            std::thread::spawn(|| panic!("on purpose"));
            std::thread::sleep(std::time::Duration::from_secs(20));
            return;
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["a_panic_in_any_thread_ends_the_process", "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(101));
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(
            said.contains("crash.rs") && said.contains("on purpose"),
            "{said}"
        );
    }
}
