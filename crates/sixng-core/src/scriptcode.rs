//! Compiled script code: resource type 0x59, inside the protected part of
//! `story000_script.rpf` and `script.rpf` (read through `rpf9toc`).
//!
//! The virtual machine is an object-oriented stack machine (types with a
//! parent, virtual methods). Layout of the unpacked resource (pointers are
//! 0x5000_0000 + offset):
//!
//! ```text
//! +0x10 u32 script id, +0x18 u16 version (0x6f)
//! +0x24 u32 rotr(x, 12) ^ script id = the RVA of a fixed function in the
//!       game executable the scripts were built for (the loader uses it to
//!       work out the base that native call targets are added to)
//! +0x28 u32 type count, +0x30 ptr types (0x88 bytes each)
//! +0xe8 ptr code, +0xf8 u32 code size; +0xf0 ptr data, +0xfc u32 data size
//! +0x114 u32 name hash
//! +0x140 u32 module count, +0x148 ptr modules, 0x18 bytes each:
//!       {u32 name hash, u32, u32 script id, u32 statics offset,
//!        u32 first type, u32 end type}; module 0 is the script itself
//! ```
//!
//! An instruction is a u16 word, then its operand bytes. Both are stored
//! transformed, so constants in code can't be found by searching for their
//! plain value; the data area is stored plainly.
//!
//! The opcode numbers are the game's own handler indices and have no names.
//! The operand length of all 530 is known, but the meaning of only some:
//! see [`Op`]. Branch targets count from the first operand byte.
use anyhow::{bail, ensure, Result};
use std::collections::BTreeSet;

/// Resource type of a compiled script.
pub const RESOURCE_TYPE: u32 = 0x59;
const VERSION: u16 = 0x6f;
const BASE: u64 = 0x5000_0000;
const WORD_MUL: u16 = 0x3315;
const BYTE_MUL: u8 = 0x6d;
const BYTE_XOR: [u8; 16] = [0x85, 0x94, 0xa7, 0xb6, 0xc1, 0xd0, 0xe3, 0xf2, 0x0d, 0x1c, 0x2f, 0x3e, 0x49, 0x58, 0x6b, 0x7a];

/// Operand bytes after each opcode word.
#[rustfmt::skip]
static OPERAND_LEN: [u8; 530] = [
    0, 1, 0, 0, 0, 0, 0, 2, 2, 1, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 2, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 2,
    1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 4, 4, 8, 4, 16, 1, 4, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    2, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 3, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 2, 2, 2, 2, 2, 2,
    3, 2, 1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 3, 5, 5,
    0, 1, 1, 1, 2, 5, 3, 6, 4, 3, 2, 6, 4, 5, 2, 1, 0, 0, 1, 1, 0, 1, 4, 5, 0, 4, 0, 0, 4, 1, 8, 4,
    1, 4, 4, 1, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 8, 16, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 2, 1, 4, 0, 2, 5, 4, 1, 2, 2, 4, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 4, 2, 2, 4, 4, 7, 6, 2, 3, 2, 2, 2, 2, 2, 2, 4, 2, 4, 4, 4, 4, 4,
    4, 6, 2, 2, 2, 2, 2, 2, 4, 2, 5, 5, 5, 5, 5, 5, 7, 5, 2, 2, 2, 2, 2, 4, 2, 2, 2, 2, 2, 4, 5, 5,
    5, 5, 7, 5, 5, 5, 5, 5, 5, 7, 5, 7, 0, 4, 4, 4, 4, 2, 2, 0, 1, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 12, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 5, 5, 2, 5, 16, 0, 5, 5, 6, 6, 2,
    2, 2, 2, 0, 4, 6, 5, 5, 4, 0, 4, 4, 0, 0, 0, 4, 4, 5,
];

/// A script that this one can call into. Module 0 is the script itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct Module {
    pub name_hash: u32,
    pub script: u32,
}

/// The parts of an instruction whose meaning is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// Call into a module at a code offset.
    Call { module: u8, target: u32 },
    /// Call of a function in the game executable, by RVA (valid only for the
    /// build the scripts shipped with).
    Native { rva: u32, args: u8, results: u8 },
    /// Virtual or interface method call. Types with bit 31 set are built in.
    Virtual { args: u8, ty: u32, slot: u16 },
    /// Call of a method of a built-in type.
    Engine { method: u8, ty: u8 },
    /// Push an integer constant.
    Const(u32),
    /// Replace the top value with the first constant if it is 0, else with
    /// the second.
    Select(u32, u32),
    Jump(i64),
    /// Branch that may fall through. The conditions are not all known.
    Branch(i64),
    /// Jump through a table of `count` i32 values at a data offset.
    Switch { count: u32, table: u32 },
    Return,
    /// Found only at the start of functions.
    Enter,
    Other,
}

/// One decoded instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Instr {
    /// Offset of the opcode word in the code.
    pub offset: usize,
    pub opcode: u16,
    operand: [u8; 16],
    len: u8,
}

impl Instr {
    /// The operand bytes, decoded.
    pub fn operand(&self) -> &[u8] {
        &self.operand[..self.len as usize]
    }

    pub fn op(&self) -> Op {
        let o = &self.operand;
        let u16_at = |i: usize| u16::from_le_bytes([o[i], o[i + 1]]);
        let u32_at = |i: usize| u32::from_le_bytes([o[i], o[i + 1], o[i + 2], o[i + 3]]);
        let near = self.offset as i64 + 2 + (o[0] as i8) as i64;
        let far = self.offset as i64 + 2 + (u32_at(0) as i32) as i64;
        match self.opcode {
            0x2d => Op::Const(o[0] as u32),
            0x2e | 0x2f => Op::Const(u32_at(0)),
            0x83 | 0x84 | 0x18e => Op::Enter,
            0x85 => Op::Call { module: o[0], target: u32_at(1) },
            0x86 => Op::Call { module: o[0], target: u16_at(1) as u32 },
            0x87 => Op::Virtual { args: o[0], ty: u32_at(1), slot: o[5] as u16 },
            0x88 => Op::Virtual { args: o[0], ty: u16_at(1) as u32, slot: o[3] as u16 },
            0x89 => Op::Virtual { args: o[0], ty: o[1] as u32 | 0x8000_0000, slot: o[2] as u16 },
            0x18f => Op::Virtual { args: o[0], ty: u32_at(1), slot: u16_at(5) },
            0x8a => Op::Engine { method: o[0], ty: o[1] },
            0x8b => Op::Native { rva: u32_at(0), args: o[4], results: o[5] },
            0x90..=0x92 => Op::Return,
            0x9c => Op::Jump(far),
            0x9d => Op::Jump(near),
            0x9e => Op::Switch { count: u32_at(0), table: u32_at(4) },
            0xa0 | 0xa3 => Op::Branch(near),
            0x9f..=0xc4 => Op::Branch(far),
            0xeb => Op::Select(u32_at(0), u32_at(4)),
            _ => Op::Other,
        }
    }
}

/// Decode the instruction at `offset`; `None` at the end of the code, for an
/// opcode the machine doesn't have, or for one cut off by the end.
pub fn decode(code: &[u8], offset: usize) -> Option<Instr> {
    let start = offset.checked_add(2)?;
    let w = code.get(offset..start)?;
    let opcode = u16::from_le_bytes([w[0], w[1]]).wrapping_mul(WORD_MUL);
    let len = *OPERAND_LEN.get(opcode as usize)?;
    let raw = code.get(start..start.checked_add(len as usize)?)?;
    let mut operand = [0u8; 16];
    for (d, (b, k)) in operand.iter_mut().zip(raw.iter().zip(BYTE_XOR)) {
        *d = (b ^ k).wrapping_mul(BYTE_MUL);
    }
    Some(Instr { offset, opcode, operand, len })
}

/// A parsed script.
pub struct Script {
    pub id: u32,
    pub name_hash: u32,
    pub type_count: u32,
    pub modules: Vec<Module>,
    pub code: Vec<u8>,
    pub data: Vec<u8>,
}

fn u32_at(d: &[u8], o: usize) -> Result<u32> {
    match d.get(o..o + 4) {
        Some(b) => Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]])),
        None => bail!("script: offset {o:#x} is outside the file"),
    }
}

/// The bytes a header pointer names (empty if `size` is 0).
fn area(d: &[u8], ptr_at: usize, size: usize) -> Result<&[u8]> {
    if size == 0 {
        return Ok(&[]);
    }
    let p = u32_at(d, ptr_at)? as u64 | (u32_at(d, ptr_at + 4)? as u64) << 32;
    let start = p.checked_sub(BASE).and_then(|s| usize::try_from(s).ok());
    let r = start.and_then(|s| d.get(s..s.checked_add(size)?));
    r.ok_or_else(|| anyhow::anyhow!("script: pointer {p:#x} (size {size:#x}) is outside the file"))
}

impl Script {
    /// Parse an unpacked script resource.
    pub fn parse(d: &[u8]) -> Result<Script> {
        let version = u32_at(d, 0x18)? as u16;
        ensure!(version == VERSION, "script: version {version:#x}, expected {VERSION:#x}");
        let id = u32_at(d, 0x10)?;
        let code = area(d, 0xe8, u32_at(d, 0xf8)? as usize)?.to_vec();
        let data = area(d, 0xf0, u32_at(d, 0xfc)? as usize)?.to_vec();
        let name_hash = u32_at(d, 0x114)?;
        let count = u32_at(d, 0x140)? as usize;
        let mut modules = Vec::new();
        for (i, m) in area(d, 0x148, count.saturating_mul(0x18))?.chunks_exact(0x18).enumerate() {
            // Entry 0 is the script itself; the game fills it in when it loads.
            modules.push(if i == 0 { Module { name_hash, script: id } } else { Module { name_hash: u32_at(m, 0)?, script: u32_at(m, 8)? } });
        }
        Ok(Script { id, name_hash, type_count: u32_at(d, 0x28)?, modules, code, data })
    }

    /// The instructions in order, from the start of the code. Ends before the
    /// end of the code only at one that can't be decoded.
    pub fn instructions(&self) -> impl Iterator<Item = Instr> + '_ {
        let mut at = 0;
        std::iter::from_fn(move || {
            let i = decode(&self.code, at)?;
            at += 2 + i.len as usize;
            Some(i)
        })
    }

    /// Script id and code offset of a call from this script.
    pub fn resolve_call(&self, module: u8, target: u32) -> Option<(u32, u32)> {
        // Module 0 is the script itself even if it lists no modules.
        if module == 0 {
            return Some((self.id, target));
        }
        self.modules.get(module as usize).map(|m| (m.script, target))
    }

    /// Where functions start: the entry instructions, the direct call targets
    /// in this script and `called` (call targets from other scripts). A
    /// function without an entry instruction that is only called virtually is
    /// not found and reads as part of the one before it.
    pub fn function_starts(&self, called: impl IntoIterator<Item = u32>) -> Vec<usize> {
        let mut bounds = BTreeSet::new();
        let mut starts: BTreeSet<usize> = called.into_iter().map(|t| t as usize).collect();
        starts.insert(0);
        for i in self.instructions() {
            bounds.insert(i.offset);
            match i.op() {
                Op::Enter => {
                    starts.insert(i.offset);
                }
                Op::Call { module, target } if self.resolve_call(module, target).is_some_and(|c| c.0 == self.id) => {
                    starts.insert(target as usize);
                }
                _ => {}
            }
        }
        starts.intersection(&bounds).copied().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encode one instruction (the reverse of `decode`).
    fn enc(opcode: u16, operand: &[u8]) -> Vec<u8> {
        let inv16 = (0..=u16::MAX).find(|x| x.wrapping_mul(WORD_MUL) == 1).unwrap();
        let inv8 = (0..=u8::MAX).find(|x| x.wrapping_mul(BYTE_MUL) == 1).unwrap();
        let mut v = opcode.wrapping_mul(inv16).to_le_bytes().to_vec();
        v.extend(operand.iter().zip(BYTE_XOR).map(|(b, k)| b.wrapping_mul(inv8) ^ k));
        v
    }

    fn file(code: &[u8], modules: &[(u32, u32)]) -> Vec<u8> {
        let mut d = vec![0u8; 0x180];
        let mut put = |o: usize, v: u32| d[o..o + 4].copy_from_slice(&v.to_le_bytes());
        put(0x10, 7);
        put(0x18, VERSION as u32);
        put(0xe8, BASE as u32 + 0x180);
        put(0xf8, code.len() as u32);
        put(0x114, 0x1234);
        put(0x140, modules.len() as u32);
        put(0x148, BASE as u32 + 0x180 + code.len() as u32);
        d.extend(code);
        for (name, script) in modules {
            for v in [*name, 0, *script, 0, 0, 0] {
                d.extend(v.to_le_bytes());
            }
        }
        d
    }

    #[test]
    fn decodes_operands() {
        let code = [enc(0x2e, &0xdead_beefu32.to_le_bytes()), enc(0x8b, &[0x10, 0x20, 0x30, 0, 2, 1]), enc(0x9d, &[0xfe]), enc(0x1f9, &[9; 16])].concat();
        let s = Script::parse(&file(&code, &[])).unwrap();
        let i: Vec<_> = s.instructions().collect();
        assert_eq!(i.len(), 4);
        assert_eq!(i[0].op(), Op::Const(0xdead_beef));
        assert_eq!(i[1].op(), Op::Native { rva: 0x30_2010, args: 2, results: 1 });
        // -2 from the first operand byte is the instruction itself.
        assert_eq!(i[2].op(), Op::Jump(i[2].offset as i64));
        assert_eq!(i[3].operand(), &[9; 16]);
    }

    #[test]
    fn functions_and_modules() {
        // 0 entry, 3 call to 12, 10 return, 12 return (a function without an
        // entry), 14 entry, 17 call into the other script.
        let code = [enc(0x83, &[0]), enc(0x85, &[0, 12, 0, 0, 0]), enc(0x90, &[]), enc(0x90, &[]), enc(0x83, &[0]), enc(0x86, &[1, 0, 0])].concat();
        let s = Script::parse(&file(&code, &[(0, 0), (0x55, 99)])).unwrap();
        // 5 is not the start of an instruction, so it is dropped.
        assert_eq!(s.function_starts([5]), [0, 12, 14]);
        assert_eq!(s.resolve_call(0, 4), Some((7, 4)));
        assert_eq!(s.resolve_call(1, 4), Some((99, 4)));
        assert_eq!(s.resolve_call(2, 4), None);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(Script::parse(&[0; 8]).is_err());
        let mut d = file(&[], &[]);
        d[0x18] = 1;
        assert!(Script::parse(&d).is_err());
        // A code pointer outside the file.
        let mut d = file(&[0, 0], &[]);
        d[0xe8 + 4] = 1;
        assert!(Script::parse(&d).is_err());
        // An unknown opcode, and an instruction cut off by the end.
        assert_eq!(decode(&enc(600, &[]), 0), None);
        assert_eq!(decode(&enc(0x2e, &[1, 2]), 0), None);
        assert_eq!(decode(&[], 0), None);
    }
}
