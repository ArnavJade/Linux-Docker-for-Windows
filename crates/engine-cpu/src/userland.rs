//! Programs for Windows that a Linux program brings along and runs by itself (SQL Server, Wine).
//! In every process of Windows the page at 0x7ffe0000 is KUSER_SHARED_DATA: the time, the
//! version, how a processor's state is stored. The userland has a page like it at the same place,
//! with values of its own, but here Windows has the real one there and never lets go. The address
//! is always a constant in the code (14,540 times `[0x7ffe....]` in SQL Server 2022, 1050 times in
//! `mov r64, imm64`), so it is changed to that of a free place before the code runs.
//! Wine's half that is ELF programs has the address too: in code, or in the variable that holds it.
use crate::mem::GuestMemory;

const PAGE: u64 = 0x7ffe_0000;

/// Where in `code` the upper half of an address in that page is.
fn constants(code: &[u8]) -> Vec<usize> {
    let is = |&at: &usize| {
        let (before, after) = (&code[..at], &code[at + 4..]);
        match *before {
            // [disp32]: ModRM with a SIB byte, which has neither base nor index
            [.., modrm, 0x25] if modrm & 0xC7 == 4 => true,
            // mov r64, imm64
            [.., rex, 0xB8..=0xBF] if rex & 0xF8 == 0x48 => after.starts_with(&[0; 4]),
            // mov r32, imm32
            [.., 0xB8..=0xBF] => true,
            // mov qword ptr [rsp+disp8], imm32
            [.., 0x48, 0xC7, 0x44, 0x24, _] => true,
            // movzx r32, [r64+disp32], an entry of a table in the page
            [.., 0x0F, 0xB6 | 0xB7, modrm] if modrm >> 6 == 2 && modrm & 7 != 4 => true,
            _ => false,
        }
    };
    (0..code.len().saturating_sub(3))
        .filter(|&at| code[at + 1] < 0x10 && code[at + 2..at + 4] == [0xFE, 0x7F])
        .filter(is)
        .map(|at| at + 2)
        .collect()
}

/// Gives code of a program for Windows, which has not run yet, another place for its page, and
/// keeps our stubs out of the memory that such programs divide up.
/// The memory must be writable.
pub fn move_page(mem: &GuestMemory, start: u64, len: u64) {
    mem.keep_out();
    change(mem, start, len, constants);
}

/// Is `path` one of Wine's own libraries?
pub fn is_wine(path: &str) -> bool {
    path.contains("/wine/") && path.ends_with(".so")
}

/// The same for a part of such a library, which is `code` or variables.
pub fn move_page_of_wine(mem: &GuestMemory, start: u64, len: u64, code: bool) {
    change(mem, start, len, if code { constants } else { pointers });
}

/// As `constants`, for variables that hold the address of the page.
fn pointers(data: &[u8]) -> Vec<usize> {
    let all = data.as_chunks::<8>().0.iter().enumerate();
    all.filter(|(_, w)| **w == PAGE.to_le_bytes())
        .map(|(i, _)| i * 8 + 2)
        .collect()
}

fn change(mem: &GuestMemory, start: u64, len: u64, find: fn(&[u8]) -> Vec<usize>) {
    // SAFETY: the caller has mapped it for writing, and nobody runs it yet.
    let code = unsafe { std::slice::from_raw_parts_mut(start as *mut u8, len as usize) };
    let all = find(code);
    if all.is_empty() {
        return;
    }
    let Some(to) = mem.granule_in(0x7000_0000..PAGE) else {
        return eprintln!("winlinux: no place for the shared page of a Windows program");
    };
    for at in all {
        code[at..at + 2].copy_from_slice(&((to >> 16) as u16).to_le_bytes());
    }
}

/// The name that a DLL gives itself in its table of exports; `read`: 4 bytes from its start on.
pub fn name(read: impl Fn(u64) -> Option<[u8; 4]>) -> Option<String> {
    let word = |at| read(at).map(|b| u32::from_le_bytes(b) as u64);
    let exports = word(word(0x3C)? + 24 + 112)?;
    if exports == 0 {
        return None;
    }
    let at = word(exports + 12)?;
    let text: Vec<u8> = (0..10).map_while(|i| read(at + i * 4)).flatten().collect();
    let text = text.split(|b| *b == 0).next()?;
    Some(String::from_utf8_lossy(text).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_told_from_numbers() {
        // mov eax, [0x7ffe0008] | mov rdx, 0x7ffe0030 | mov edx, 0x7ffe0320
        assert_eq!(constants(&[0x8B, 4, 0x25, 8, 0, 0xFE, 0x7F]), [5]);
        let long = [0x48, 0xBA, 0x30, 0, 0xFE, 0x7F, 0, 0, 0, 0];
        assert_eq!(constants(&long), [4]);
        assert_eq!(constants(&[0x90, 0xBA, 0x20, 3, 0xFE, 0x7F]), [4]);
        // mov qword ptr [rsp+0x40], 0x7ffe0000
        assert_eq!(
            constants(&[0x48, 0xC7, 0x44, 0x24, 0x40, 0, 0, 0xFE, 0x7F]),
            [7]
        );
        // movzx eax, byte ptr [rcx+0x7ffe0274]
        assert_eq!(constants(&[0x0F, 0xB6, 0x81, 0x74, 2, 0xFE, 0x7F]), [5]);
        let mut data = [0; 24];
        data[8..16].copy_from_slice(&PAGE.to_le_bytes());
        assert_eq!(pointers(&data), [10]);
        // a longer number; lea ecx, [rax+0x7ffe0003], an error code; not in the page
        let mut other = long;
        other[8] = 1;
        assert_eq!(constants(&other), []);
        assert_eq!(constants(&[0x8D, 0x88, 3, 0, 0xFE, 0x7F]), []);
        assert_eq!(constants(&[0x8B, 4, 0x25, 8, 0x10, 0xFE, 0x7F]), []);
    }
}
