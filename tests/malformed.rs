//! Malformed-input regression tests: header fields that point past the end
//! of the file must give an error or a clamped result, never a panic.
//!
//! Fixtures are compiled from tests/fixtures/sample.c with `cc` and then
//! patched in memory (ELF64 little-endian, as built on x86-64 Linux).

use ghostbin::binary::BinaryAnalyzer;

use std::path::PathBuf;
use std::process::Command;

fn build(name: &str, args: &[&str]) -> Vec<u8> {
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/sample.c");
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let status = Command::new("cc")
        .args(args)
        .arg("-o")
        .arg(&out)
        .arg(src)
        .status()
        .expect("failed to invoke cc to build test fixture");
    assert!(status.success(), "cc failed to build fixture");
    std::fs::read(out).unwrap()
}

fn u16_at(d: &[u8], o: usize) -> usize {
    u16::from_le_bytes(d[o..o + 2].try_into().unwrap()) as usize
}
fn u32_at(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(d[o..o + 4].try_into().unwrap())
}
fn u64_at(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(d[o..o + 8].try_into().unwrap())
}
fn put_u64(d: &mut [u8], o: usize, v: u64) {
    d[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

/// (name, header offset in file) for every section header.
fn sections(d: &[u8]) -> Vec<(String, usize)> {
    let shoff = u64_at(d, 0x28) as usize;
    let shentsize = u16_at(d, 0x3a);
    let shnum = u16_at(d, 0x3c);
    let shstrndx = u16_at(d, 0x3e);
    let strtab = u64_at(d, shoff + shstrndx * shentsize + 0x18) as usize;
    (0..shnum)
        .map(|i| {
            let h = shoff + i * shentsize;
            let n = strtab + u32_at(d, h) as usize;
            let end = d[n..].iter().position(|&b| b == 0).unwrap() + n;
            (String::from_utf8_lossy(&d[n..end]).into_owned(), h)
        })
        .collect()
}

async fn load(name: &str, data: &[u8]) -> (BinaryAnalyzer, String) {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&path, data).unwrap();
    let mut analyzer = BinaryAnalyzer::new();
    let id = analyzer.load(path.to_str().unwrap()).await.unwrap();
    (analyzer, id)
}

/// No section headers (so disassembly falls back to PT_LOAD), the code
/// segment's p_filesz pointing far past EOF, and zero-sized symbols.
#[tokio::test]
async fn test_segment_past_eof_does_not_panic() {
    let mut d = build("ghostbin_malformed.so", &["-shared", "-fPIC", "-O0"]);

    let (_, dynsym) = sections(&d)
        .into_iter()
        .find(|(n, _)| n == ".dynsym")
        .expect("no .dynsym");
    let (off, size) = (u64_at(&d, dynsym + 0x18) as usize, u64_at(&d, dynsym + 0x20) as usize);
    for sym in (off..off + size).step_by(24) {
        put_u64(&mut d, sym + 16, 0); // st_size = 0
    }

    let phoff = u64_at(&d, 0x20) as usize;
    let (phentsize, phnum) = (u16_at(&d, 0x36), u16_at(&d, 0x38));
    for i in 0..phnum {
        let ph = phoff + i * phentsize;
        if u32_at(&d, ph) == 1 && u32_at(&d, ph + 4) & 1 != 0 {
            put_u64(&mut d, ph + 0x20, 0x10_0000); // p_filesz
        }
    }

    // Drop the section headers.
    put_u64(&mut d, 0x28, 0);
    d[0x3c..0x40].fill(0);

    let (analyzer, id) = load("ghostbin_malformed_patched.so", &d).await;
    let functions = analyzer.get_functions(&id).unwrap();
    let add = functions.iter().find(|f| f.name == "add").expect("add not found");
    let addr = format!("0x{:x}", add.address);

    // Must not panic; clamped to the real file it still disassembles.
    let insns = analyzer.disassemble_function(&id, &addr).unwrap();
    assert!(!insns.is_empty());
    let _ = analyzer.decompile_function(&id, &addr);
    let _ = analyzer.get_cfg(&id);
}

/// Stripped binary (prologue scan path) whose .text sh_size wraps around
/// when added to sh_offset.
#[tokio::test]
async fn test_text_size_overflow_does_not_panic() {
    let mut d = build("ghostbin_malformed_stripped", &["-O0", "-s"]);
    let (_, text) = sections(&d)
        .into_iter()
        .find(|(n, _)| n == ".text")
        .expect("no .text");
    let sh_offset = u64_at(&d, text + 0x18);
    put_u64(&mut d, text + 0x20, u64::MAX - sh_offset + 0x10); // sh_size

    let (analyzer, id) = load("ghostbin_malformed_stripped_patched", &d).await;
    assert!(analyzer.get_info(&id).is_ok());
}
