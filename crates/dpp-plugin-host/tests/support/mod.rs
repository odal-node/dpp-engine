//! A plugin made of canned answers, for tests of the host.
//!
//! The host's tests need plugins that misbehave: that state a metric twice, never
//! finish, ask for too much memory or were built for another contract. The SDK refuses to
//! build most of those, so this writes the component by hand. It ignores the data it is
//! given. Real plugins, built with the SDK, are run in `tests/sdk_abi.rs`.

// Each suite uses its own part of this.
#![allow(dead_code)]

use wit_component::{ComponentEncoder, StringEncoding};
use wit_parser::Resolve;

/// What `calculate-metrics` of a [`Fake`] does.
pub enum Does {
    /// Answers with this status, these metrics, and this many violations.
    Assess(u8, Vec<(&'static str, f64)>, usize),
    /// Answers that the plugin failed, with this text.
    Fail(&'static str),
    /// Never comes back.
    Loop,
    /// Asks for 100 MiB, and traps if it is given them.
    GrowMemory,
    /// Answers with 100 violations that all point at the same text of 64 KiB.
    Repeat,
}

/// `compliance-status`, in the order the contract lists them.
pub const COMPLIANT: u8 = 0;
pub const NON_COMPLIANT: u8 = 1;
pub const NOT_ASSESSED: u8 = 2;
pub const PASSTHROUGH: u8 = 3;

/// A plugin that states what it is told to.
pub struct Fake<'a> {
    pub product_group: &'a str,
    pub version: &'static str,
    /// The highest schema version it declares; the lowest is 1.0.0.
    pub newest_schema: &'static str,
    /// The version of the contract it was built for.
    pub contract: &'static str,
    /// Makes it import a function.
    pub imports: bool,
    pub does: Does,
}

impl Fake<'_> {
    /// A battery plugin that answers with one CO₂e figure.
    pub fn battery(co2e: f64) -> Self {
        Self {
            product_group: "battery",
            version: "1.2.3",
            newest_schema: "99.0.0",
            contract: "2.0.0",
            imports: false,
            does: Does::Assess(NOT_ASSESSED, vec![("co2e_score", co2e)], 0),
        }
    }

    /// [`Self::battery`], doing this instead.
    pub fn that(does: Does) -> Self {
        Self {
            does,
            ..Self::battery(0.0)
        }
    }

    /// The compiled component.
    pub fn component(&self) -> Vec<u8> {
        let mut wit = dpp_plugin_traits::WIT.replace(
            "package odal:plugin@2.0.0;",
            &format!("package odal:plugin@{};", self.contract),
        );
        if self.imports {
            wit = wit.replace(
                "    export product-group;",
                "    import now: func() -> u64;\n    export product-group;",
            );
        }
        let mut module = wat::parse_str(self.module()).expect("the fake plugin parses");
        let mut resolve = Resolve::default();
        let package = resolve
            .push_str("plugin.wit", &wit)
            .expect("the contract parses");
        let world = resolve
            .select_world(&[package], Some("product-group-plugin"))
            .expect("the contract has the world");
        wit_component::embed_component_metadata(&mut module, &resolve, world, StringEncoding::UTF8)
            .expect("the contract fits into the module");
        ComponentEncoder::default()
            .module(&module)
            .and_then(|encoder| encoder.validate(true).encode())
            .expect("the fake plugin is a component")
    }

    /// The core module: canned answers in memory, and functions that point at them.
    fn module(&self) -> String {
        let mut memory = Memory::default();
        let descriptor = self.descriptor(&mut memory);
        let valid = memory.record(&[0; 16]);
        let (body, answer) = match &self.does {
            Does::Assess(status, metrics, violations) => {
                ("", assessment(&mut memory, *status, metrics, *violations))
            }
            Does::Fail(why) => ("", failure(&mut memory, why)),
            Does::Loop => ("(loop $spin (br $spin))", valid),
            Does::Repeat => ("", repeated(&mut memory)),
            Does::GrowMemory => (
                "(if (i32.ne (memory.grow (i32.const 1600)) (i32.const -1)) (then unreachable))",
                assessment(&mut memory, NOT_ASSESSED, &[], 0),
            ),
        };
        let interface = format!("odal:plugin/product-group@{}", self.contract);
        let (import, use_import) = if self.imports {
            (
                r#"(import "$root" "now" (func $now (result i64)))"#,
                "(drop (call $now))",
            )
        } else {
            ("", "")
        };
        let data: String = memory.0.iter().map(|b| format!("\\{b:02x}")).collect();
        // The data and the two texts of the context: a pointer and a length, and for each
        // text whether it is there, a pointer and a length.
        let parameters = "(param i32 i32 i32 i32 i32 i32 i32 i32)";
        format!(
            r#"(module
  {import}
  (memory (export "memory") 4)
  (global $next (mut i32) (i32.const 65536))
  (data (i32.const {BASE}) "{data}")
  (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
    (local $at i32)
    (local.set $at (global.get $next))
    (global.set $next (i32.add (global.get $next) (i32.and (i32.add (local.get 3) (i32.const 15)) (i32.const -16))))
    (local.get $at))
  (func (export "{interface}#describe") (result i32) {use_import} (i32.const {descriptor}))
  (func (export "{interface}#validate") {parameters} (result i32) (i32.const {valid}))
  (func (export "{interface}#calculate-metrics") {parameters} (result i32)
    {body}
    (i32.const {answer}))
)"#
        )
    }

    fn descriptor(&self, memory: &mut Memory) -> u32 {
        let mut record = Vec::new();
        for text in [
            self.product_group,
            "Fake",
            self.version,
            "Canned answers",
            "BSL-1.1",
            "The host's tests",
        ] {
            record.extend(memory.text(text));
        }
        // No homepage: whether it is there, padded, and a pointer and a length.
        record.extend([0; 12]);
        let mut range = memory.text("1.0.0").to_vec();
        range.extend(memory.text(self.newest_schema));
        let range = memory.record(&range);
        record.extend(range.to_le_bytes());
        record.extend(1u32.to_le_bytes());
        memory.record(&record)
    }
}

fn assessment(memory: &mut Memory, status: u8, metrics: &[(&str, f64)], violations: usize) -> u32 {
    let mut stated = Vec::new();
    for (name, value) in metrics {
        stated.extend(memory.text(name));
        stated.extend(value.to_le_bytes());
    }
    let stated = memory.record(&stated);
    let mut found = Vec::new();
    for _ in 0..violations {
        for text in ["fake.found", "/field", "Something is wrong."] {
            found.extend(memory.text(text));
        }
    }
    let found = memory.record(&found);
    // `ok`, padded; the status, padded; three lists; and no `extra`.
    let mut record = vec![0, 0, 0, 0, status, 0, 0, 0];
    for (at, len) in [(stated, metrics.len()), (found, violations), (0, 0)] {
        record.extend(at.to_le_bytes());
        record.extend((len as u32).to_le_bytes());
    }
    record.extend([0; 12]);
    memory.record(&record)
}

/// 19 MiB for whoever copies it, out of a memory of 256 KiB.
fn repeated(memory: &mut Memory) -> u32 {
    const TIMES: u32 = 100;
    let same: Vec<u8> = [131_072u32, 65_536]
        .iter()
        .flat_map(|part| part.to_le_bytes())
        .collect();
    let found = memory.record(&same.repeat(3 * TIMES as usize));
    let mut record = vec![0, 0, 0, 0, NON_COMPLIANT, 0, 0, 0];
    for part in [0, 0, found, TIMES, 0, 0] {
        record.extend(part.to_le_bytes());
    }
    record.extend([0; 12]);
    memory.record(&record)
}

fn failure(memory: &mut Memory, why: &str) -> u32 {
    // `err`, padded; `internal`, the fifth case, padded; and its text.
    let mut record = vec![1, 0, 0, 0, 4, 0, 0, 0];
    record.extend(memory.text(why));
    record.extend([0; 32]);
    memory.record(&record)
}

const BASE: u32 = 1024;

/// The plugin's memory from [`BASE`] on, filled from front to back.
#[derive(Default)]
struct Memory(Vec<u8>);

impl Memory {
    /// Place `bytes` and return where they are.
    fn record(&mut self, bytes: &[u8]) -> u32 {
        self.0.resize(self.0.len().next_multiple_of(8), 0);
        let at = BASE + self.0.len() as u32;
        self.0.extend(bytes);
        at
    }

    /// Place a text and return its pointer and length, as a record holds them.
    fn text(&mut self, text: &str) -> [u8; 8] {
        let at = self.record(text.as_bytes()).to_le_bytes();
        let len = (text.len() as u32).to_le_bytes();
        [at[0], at[1], at[2], at[3], len[0], len[1], len[2], len[3]]
    }
}
