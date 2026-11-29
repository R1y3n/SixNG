//! Text output of the `script-code` command.
use anyhow::Result;
use serde_json::json;
use sixng_core::scriptcode::{Instr, Op, Script};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::Path;

#[derive(Default)]
pub struct Summary {
    pub functions: usize,
    pub instructions: usize,
    /// Scripts whose code did not decode to the end.
    pub undecoded: usize,
    pub written: usize,
    pub found: usize,
}

fn text(s: &Script, i: &Instr) -> String {
    match i.op() {
        Op::Call { module, target } => match s.resolve_call(module, target) {
            Some((id, t)) if id == s.id => format!("call {t:#x}"),
            Some((id, t)) => format!("call {id:08x}:{t:#x}"),
            None => format!("call module {module}:{target:#x}"),
        },
        Op::Native { rva, args, results } => format!("native {rva:#x} args={args} results={results}"),
        Op::Virtual { args, ty, slot } => format!("virtual type={ty:#x} slot={slot} args={args}"),
        Op::Engine { method, ty } => format!("engine type={ty} method={method}"),
        Op::Const(v) => format!("const {v:#x}"),
        Op::Select(a, b) => format!("select zero={a:#x} nonzero={b:#x}"),
        Op::Jump(t) => format!("jump {t:#x}"),
        Op::Branch(t) => format!("branch {t:#x}"),
        Op::Switch { count, table } => format!("switch count={count} table=data+{table:#x}"),
        Op::Return => "return".into(),
        Op::Enter => "enter".into(),
        Op::Other => String::new(),
    }
}

/// Write the index, the disassembly of the scripts `dump` picks and the
/// places where the code uses one of the `find` constants.
pub fn write(scripts: &[(String, Script)], dir: &Path, dump: impl Fn(u32) -> bool, find: &HashSet<u32>) -> Result<Summary> {
    let mut called: HashMap<u32, BTreeSet<u32>> = HashMap::new();
    for (_, s) in scripts {
        for i in s.instructions() {
            if let Op::Call { module, target } = i.op() {
                if let Some((id, t)) = s.resolve_call(module, target).filter(|c| c.0 != s.id) {
                    called.entry(id).or_default().insert(t);
                }
            }
        }
    }
    let mut sum = Summary::default();
    let mut index = sixng_core::atomic::AtomicFile::create(dir.join("index.jsonl"))?;
    let mut hits = if find.is_empty() { None } else { Some(sixng_core::atomic::AtomicFile::create(dir.join("find.jsonl"))?) };
    for (src, s) in scripts {
        let starts = s.function_starts(called.get(&s.id).into_iter().flatten().copied());
        let mut txt = if dump(s.id) { Some(sixng_core::atomic::AtomicFile::create(dir.join(format!("{:08x}.txt", s.id)))?) } else { None };
        let (mut next, mut function, mut count, mut end) = (0, 0, 0usize, 0);
        let mut natives = BTreeSet::new();
        for i in s.instructions() {
            if starts.get(next) == Some(&i.offset) {
                function = i.offset;
                next += 1;
                if let Some(w) = &mut txt {
                    writeln!(w, "\nfunction {function:#x}")?;
                }
            }
            count += 1;
            end = i.offset + 2 + i.operand().len();
            if let Op::Native { rva, .. } = i.op() {
                natives.insert(rva);
            }
            if let Some(w) = &mut txt {
                let raw: String = i.operand().iter().map(|b| format!("{b:02x}")).collect();
                let line = format!("  {:06x}  {:03x} {raw:<32} {}", i.offset, i.opcode, text(s, &i));
                writeln!(w, "{}", line.trim_end())?;
            }
            if let Some(w) = &mut hits {
                // Every position in the operand: the fields of most opcodes
                // are not known, so a few of these can be chance matches.
                for c in i.operand().windows(4) {
                    let v = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
                    if find.contains(&v) {
                        sum.found += 1;
                        let hit = json!({"value": format!("{v:08x}"), "script": format!("{:08x}", s.id),
                            "function": format!("{function:x}"), "offset": format!("{:x}", i.offset), "opcode": format!("{:03x}", i.opcode)});
                        writeln!(w, "{hit}")?;
                    }
                }
            }
        }
        if let Some(w) = txt {
            w.commit()?;
            sum.written += 1;
        }
        let complete = end == s.code.len();
        sum.functions += starts.len();
        sum.instructions += count;
        sum.undecoded += !complete as usize;
        let natives: Vec<_> = natives.iter().map(|n| format!("{n:x}")).collect();
        let modules: Vec<_> = s.modules.iter().map(|m| format!("{:08x}", m.script)).collect();
        let rec = json!({"id": format!("{:08x}", s.id), "name_hash": format!("{:08x}", s.name_hash), "file": src,
            "code_bytes": s.code.len(), "data_bytes": s.data.len(), "types": s.type_count, "functions": starts.len(),
            "instructions": count, "decoded_to_end": complete, "natives": natives, "modules": modules});
        writeln!(index, "{rec}")?;
    }
    index.commit()?;
    if let Some(w) = hits {
        w.commit()?;
    }
    Ok(sum)
}
