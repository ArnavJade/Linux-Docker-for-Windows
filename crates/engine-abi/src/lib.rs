//! Linux x86-64 kernel ABI definitions. Pure data: no dependencies, no unsafe.
#![no_std]

pub mod errno;
pub mod flags;
pub mod structs;
pub mod sysno;

pub use structs::*;
