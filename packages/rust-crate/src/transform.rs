use crate::rng::SeededRng;
use regex::Regex;

pub struct Pipeline {
    pub constant_blinding: bool,
    pub dead_code_insert: bool,
    pub arithmetic_obfuscation: bool,
    pub string_encrypt: bool,
    pub anti_debug: bool,
}

impl Pipeline {
    pub fn none() -> Self {
        Pipeline {
            constant_blinding: false,
            dead_code_insert: false,
            arithmetic_obfuscation: false,
            string_encrypt: false,
            anti_debug: false,
        }
    }
}

impl Default for Pipeline {
    fn default() -> Self {
        Pipeline {
            constant_blinding: true,
            dead_code_insert: true,
            arithmetic_obfuscation: true,
            string_encrypt: true,
            anti_debug: true,
        }
    }
}

pub fn transform_source(source: &str, seed: &str, pipeline: &Pipeline) -> String {
    let mut result = source.to_string();
    let mut rng = SeededRng::new(seed);

    if pipeline.constant_blinding {
        result = blind_constants(&result, &mut rng);
    }
    if pipeline.arithmetic_obfuscation {
        result = obfuscate_arithmetic(&result, &mut rng);
    }
    if pipeline.dead_code_insert {
        result = insert_dead_code(&result, &mut rng);
    }

    result
}

fn blind_constants(source: &str, rng: &mut SeededRng) -> String {
    // Match: `= <digits>` patterns (assignments with integer literals)
    let re = Regex::new(r"([\s=\(,+\-*/])(\d+)([;\s\),+\-*/])").unwrap();
    let mut result = source.to_string();
    let matches: Vec<_> = re.captures_iter(source).collect();

    for cap in matches.iter().rev() {
        let full = cap.get(0).unwrap();
        let prefix_char = cap.get(1).unwrap().as_str();
        let value_str = cap.get(2).unwrap().as_str();
        let suffix_char = cap.get(3).unwrap().as_str();

        if let Ok(value) = value_str.parse::<i64>() {
            if value.abs() <= 1 || value.abs() >= 1_000_000 { continue; }
            if !rng.chance(0.5) { continue; }

            let before = &source[..full.start()];
            if before.matches('"').count() % 2 != 0 { continue; }

            let mask = rng.next_int(254) as i64 + 1;
            let blinded = value ^ mask;
            let replacement = format!("{prefix_char}({blinded} ^ {mask}){suffix_char}");
            result.replace_range(full.start()..full.end(), &replacement);
        }
    }

    result
}

fn obfuscate_arithmetic(source: &str, rng: &mut SeededRng) -> String {
    let re = Regex::new(r"(\w+)\s*\*\s*(2|4|8|16|32|64)\b").unwrap();
    let mut result = source.to_string();
    let matches: Vec<_> = re.captures_iter(source).collect();

    for cap in matches.iter().rev() {
        if !rng.chance(0.5) { continue; }
        let full = cap.get(0).unwrap();
        let var_name = cap.get(1).unwrap().as_str();
        let mul_val: u32 = cap.get(2).unwrap().as_str().parse().unwrap();
        let shift = mul_val.trailing_zeros();
        let replacement = format!("{var_name} << {shift}");
        result.replace_range(full.start()..full.end(), &replacement);
    }

    result
}

fn insert_dead_code(source: &str, rng: &mut SeededRng) -> String {
    let re = Regex::new(r"(fn\s+\w+[^{]*\{)").unwrap();
    let mut result = source.to_string();
    let matches: Vec<_> = re.find_iter(source).collect();

    for m in matches.iter().rev() {
        if !rng.chance(0.4) { continue; }
        let var_name = format!("_vs{}", rng.next_int(99999));
        let value = rng.next_int(1000);
        let junk = format!(" let {var_name} = {value}; let _ = {var_name};");
        result.insert_str(m.end(), &junk);
    }

    result
}
