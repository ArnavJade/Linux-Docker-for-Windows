//! Debug tool: runs a command under the Win32 debug API and prints every
//! first-chance access violation (and the exit codes) of it and its children,
//! with RIP/RSP. Catches faults the process itself cannot report: when the
//! exception cannot be dispatched (no room on the stack RSP points into), the
//! VEH and the unhandled-exception filter never run, but the debugger still sees
//! the first chance. Usage:
//!   cargo run --release -p cli-runner --example faultcatch -- target\release\winlinux.exe run IMAGE CMD...
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Diagnostics::Debug::*;
use windows_sys::Win32::System::Threading::*;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd: Vec<u16> = args
        .iter()
        .map(|a| format!("\"{a}\""))
        .collect::<Vec<_>>()
        .join(" ")
        .encode_utf16()
        .chain([0])
        .collect();
    // SAFETY: plain Win32 debug-loop calls with locally owned structs.
    unsafe {
        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let mut cmd = cmd;
        if CreateProcessW(
            std::ptr::null(),
            cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            DEBUG_PROCESS,
            std::ptr::null(),
            std::ptr::null(),
            &si,
            &mut pi,
        ) == 0
        {
            eprintln!("CreateProcess failed: {}", GetLastError());
            std::process::exit(1);
        }
        let mut threads = std::collections::HashMap::new();
        let mut live = 0i32;
        loop {
            let mut ev: DEBUG_EVENT = std::mem::zeroed();
            if WaitForDebugEvent(&mut ev, INFINITE) == 0 {
                break;
            }
            let mut status = DBG_CONTINUE;
            match ev.dwDebugEventCode {
                CREATE_PROCESS_DEBUG_EVENT => {
                    live += 1;
                    threads.insert(ev.dwThreadId, ev.u.CreateProcessInfo.hThread);
                }
                CREATE_THREAD_DEBUG_EVENT => {
                    threads.insert(ev.dwThreadId, ev.u.CreateThread.hThread);
                }
                EXIT_PROCESS_DEBUG_EVENT => {
                    eprintln!(
                        "[faultcatch] pid {} exit {:#x}",
                        ev.dwProcessId, ev.u.ExitProcess.dwExitCode
                    );
                    live -= 1;
                }
                EXCEPTION_DEBUG_EVENT => {
                    let e = &ev.u.Exception;
                    let r = &e.ExceptionRecord;
                    let first = e.dwFirstChance != 0;
                    if r.ExceptionCode != EXCEPTION_BREAKPOINT {
                        status = DBG_EXCEPTION_NOT_HANDLED;
                    }
                    if r.ExceptionCode == EXCEPTION_ACCESS_VIOLATION || !first {
                        let mut ctx: CONTEXT = std::mem::zeroed();
                        ctx.ContextFlags = CONTEXT_FULL_AMD64;
                        let h = threads
                            .get(&ev.dwThreadId)
                            .copied()
                            .unwrap_or(std::ptr::null_mut());
                        GetThreadContext(h, &mut ctx);
                        eprintln!(
                            "[faultcatch] pid {} tid {} {} code {:#x} rip {:#x} rsp {:#x} addr [{:#x}, {:#x}]",
                            ev.dwProcessId,
                            ev.dwThreadId,
                            if first { "first" } else { "SECOND" },
                            r.ExceptionCode,
                            ctx.Rip,
                            ctx.Rsp,
                            r.ExceptionInformation[0],
                            r.ExceptionInformation[1]
                        );
                    }
                }
                _ => {}
            }
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, status);
            if live == 0 {
                break;
            }
        }
    }
}
