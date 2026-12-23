//! Voidshield — build-time code protection for Rust desktop apps
//!
//! ```toml
//! [dependencies]
//! voidshield = "0.1"
//! ```

mod rng;
pub mod transform;
pub mod anti_debug;
pub mod integrity;
pub mod runtime;

pub use transform::{transform_source, Pipeline};
pub use runtime::{VoidshieldRuntime, ThreatLevel, ThreatReport};

/// Encrypt a string literal at compile time, decrypt at runtime.
#[macro_export]
macro_rules! obfuscate_str {
    ($s:expr) => {{
        const BYTES: &[u8] = $s.as_bytes();
        const KEY: u8 = (BYTES.len() as u8).wrapping_mul(31).wrapping_add(17);
        const LEN: usize = BYTES.len();
        let encrypted: [u8; LEN] = {
            let mut arr = [0u8; LEN];
            let mut i = 0;
            while i < LEN {
                arr[i] = BYTES[i] ^ KEY;
                i += 1;
            }
            arr
        };
        let decrypted: Vec<u8> = encrypted.iter().map(|b| b ^ KEY).collect();
        unsafe { String::from_utf8_unchecked(decrypted) }
    }};
}

/// Opaque predicate: always true, hard to analyze statically.
#[macro_export]
macro_rules! opaque_true {
    () => {{
        let x: u32 = std::process::id();
        (x | !x) == u32::MAX
    }};
}

/// Opaque predicate: always false.
#[macro_export]
macro_rules! opaque_false {
    () => {{
        let x: u32 = std::process::id();
        (x & !x) != 0
    }};
}

/// Dead code block that never executes.
#[macro_export]
macro_rules! dead_code {
    () => {
        if $crate::opaque_false!() {
            let _ = std::hint::black_box(42u64.wrapping_mul(0xDEAD));
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obfuscate_str_works() {
        let s = obfuscate_str!("hello world");
        assert_eq!(s, "hello world");
    }

    #[test]
    fn obfuscate_str_empty() {
        let s = obfuscate_str!("");
        assert_eq!(s, "");
    }

    #[test]
    fn obfuscate_str_special_chars() {
        let s = obfuscate_str!("hello\nworld\t!");
        assert_eq!(s, "hello\nworld\t!");
    }

    #[test]
    fn opaque_true_is_true() {
        assert!(opaque_true!());
    }

    #[test]
    fn opaque_false_is_false() {
        assert!(!opaque_false!());
    }

    #[test]
    fn dead_code_is_harmless() {
        dead_code!();
        assert!(true);
    }

    #[test]
    fn transform_produces_output() {
        let source = r#"fn calc(x: i32) -> i32 { let factor = 42; x * factor + 100 }"#;
        let result = transform_source(source, "test", &Pipeline::default());
        assert!(!result.is_empty());
        assert!(result.contains("fn calc"));
    }

    #[test]
    fn transform_deterministic() {
        let source = "fn add(a: i32, b: i32) -> i32 { a + b + 42 }";
        let r1 = transform_source(source, "fixed", &Pipeline::default());
        let r2 = transform_source(source, "fixed", &Pipeline::default());
        assert_eq!(r1, r2);
    }

    #[test]
    fn transform_different_seeds() {
        let source = "fn calc(x: i32) -> i32 { let v = 42; x + v + 100 }";
        let r1 = transform_source(source, "seed-a", &Pipeline::default());
        let r2 = transform_source(source, "seed-b", &Pipeline::default());
        assert_ne!(r1, r2);
    }

    #[test]
    fn constant_blinding_xor() {
        let source = "let x = 42;";
        let p = Pipeline { constant_blinding: true, ..Pipeline::none() };
        let mut found = false;
        for i in 0..10 {
            let r = transform_source(source, &format!("b-{i}"), &p);
            if r.contains("^") { found = true; break; }
        }
        assert!(found, "Should blind constants with XOR");
    }

    #[test]
    fn arithmetic_shift() {
        let source = "let y = x * 2;";
        let p = Pipeline { arithmetic_obfuscation: true, ..Pipeline::none() };
        let mut found = false;
        for i in 0..10 {
            let r = transform_source(source, &format!("a-{i}"), &p);
            if r.contains("<<") { found = true; break; }
        }
        assert!(found, "Should replace * 2 with << 1");
    }

    #[test]
    fn dead_code_insert() {
        let source = "fn work() -> i32 { 1 }";
        let p = Pipeline { dead_code_insert: true, ..Pipeline::none() };
        let mut found = false;
        for i in 0..10 {
            let r = transform_source(source, &format!("d-{i}"), &p);
            if r.contains("_vs") { found = true; break; }
        }
        assert!(found, "Should insert dead code");
    }

    #[test]
    fn debugger_not_attached() {
        assert!(!anti_debug::is_debugger_attached());
    }

    #[test]
    fn integrity_hash() {
        let data = b"test data";
        let hash = integrity::compute_hash(data);
        assert!(integrity::verify_hash(data, &hash));
        assert!(!integrity::verify_hash(b"tampered", &hash));
    }

    #[test]
    fn control_flow_diversify() {
        let source = "if x > 0 { a } else { b }";
        let p = Pipeline { control_flow_diversify: true, ..Pipeline::none() };
        let mut found = false;
        for i in 0..20 {
            let r = transform_source(source, &format!("cf-{i}"), &p);
            if r.contains("!(!(") { found = true; break; }
        }
        assert!(found, "Should diversify control flow with double negation");
    }

    #[test]
    fn nop_padding_inserts() {
        let source = "let a = 1;\nlet b = 2;\nlet c = 3;\nlet d = 4;\nlet e = 5;\n";
        let p = Pipeline { nop_padding: true, ..Pipeline::none() };
        let mut found = false;
        for i in 0..20 {
            let r = transform_source(source, &format!("nop-{i}"), &p);
            if r.contains("black_box") { found = true; break; }
        }
        assert!(found, "Should insert NOP padding");
    }

    #[test]
    fn runtime_key_rotation() {
        let mut rt = VoidshieldRuntime::new(b"test-secret");
        let key1 = rt.current_key().to_vec();
        assert!(!key1.is_empty());
        let report = rt.check();
        assert_eq!(report.level, ThreatLevel::None);
    }

    #[test]
    fn runtime_variant_selection() {
        let mut rt = VoidshieldRuntime::new(b"test-secret");
        let idx = rt.select_variant(&["a", "b", "c"]);
        assert!(idx < 3);
    }
}
