#![no_std]
// Same interface as windows-link 0.2.1, but links libwindows.0.53.0.a (shipped by
// windows_x86_64_gnu) instead of using raw-dylib. Only valid for x86_64-pc-windows-gnu.
extern crate windows_x86_64_gnu; // provides libwindows.0.53.0.a on the link path

#[macro_export]
macro_rules! link {
    ($library:literal $abi:literal $($link_name:literal)? fn $($function:tt)*) => (
        #[link(name = "windows.0.53.0")]
        unsafe extern $abi {
            $(#[link_name=$link_name])?
            pub fn $($function)*;
        }
    )
}
