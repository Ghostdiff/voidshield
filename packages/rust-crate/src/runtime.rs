use sha2::{Sha256, Digest};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct VoidshieldRuntime {
    key_chain: KeyChain,
    tripwire: TripwireMonitor,
    selector: VariantSelector,
}

impl VoidshieldRuntime {
    pub fn new(master_secret: &[u8]) -> Self {
        VoidshieldRuntime {
            key_chain: KeyChain::new(master_secret),
            tripwire: TripwireMonitor::new(),
            selector: VariantSelector::new(),
        }
    }

    pub fn check(&mut self) -> ThreatReport {
        let report = self.tripwire.check();
        if report.level != ThreatLevel::None {
            if self.tripwire.should_rotate() {
                self.key_chain.rotate();
                self.tripwire.reset();
            }
        }
        if self.key_chain.should_rotate() {
            self.key_chain.rotate();
        }
        report
    }

    pub fn current_key(&self) -> &[u8] {
        &self.key_chain.key
    }

    pub fn select_variant<T>(&mut self, variants: &[T]) -> usize {
        self.selector.select(variants.len())
    }
}

struct KeyChain {
    master: Vec<u8>,
    slot: u64,
    key: Vec<u8>,
}

impl KeyChain {
    fn new(master_secret: &[u8]) -> Self {
        let mut chain = KeyChain {
            master: master_secret.to_vec(),
            slot: 0,
            key: Vec::new(),
        };
        chain.key = chain.derive(0);
        chain
    }

    fn rotate(&mut self) {
        self.slot += 1;
        self.key = self.derive(self.slot);
    }

    fn should_rotate(&self) -> bool {
        if self.slot == 0 { return true; }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        (now.as_secs() / 60) % 5 == 0
    }

    fn derive(&self, slot: u64) -> Vec<u8> {
        let mut hasher = Sha256::new();
        hasher.update(&self.master);
        hasher.update(format!("voidshield:slot:{slot}").as_bytes());
        hasher.finalize().to_vec()
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ThreatLevel { None, Low, Medium, High }

#[derive(Debug)]
pub struct ThreatReport {
    pub level: ThreatLevel,
    pub signals: Vec<String>,
}

struct TripwireMonitor {
    escalation_count: u32,
}

impl TripwireMonitor {
    fn new() -> Self {
        TripwireMonitor { escalation_count: 0 }
    }

    fn check(&mut self) -> ThreatReport {
        let mut signals = Vec::new();

        if self.detect_timing() { signals.push("timing_anomaly".into()); }
        if crate::anti_debug::is_debugger_attached() { signals.push("debugger_attached".into()); }
        if self.detect_integrity() { signals.push("integrity_violation".into()); }

        let level = match signals.len() {
            0 => ThreatLevel::None,
            1 => ThreatLevel::Low,
            2 => ThreatLevel::Medium,
            _ => ThreatLevel::High,
        };

        if level != ThreatLevel::None {
            self.escalation_count += 1;
        }

        ThreatReport { level, signals }
    }

    fn should_rotate(&self) -> bool {
        self.escalation_count >= 3
    }

    fn reset(&mut self) {
        self.escalation_count = 0;
    }

    fn detect_timing(&self) -> bool {
        let start = std::time::Instant::now();
        let mut dummy = 0u64;
        for i in 0..1000 { dummy = dummy.wrapping_add(i); }
        std::hint::black_box(dummy);
        start.elapsed().as_millis() > 50
    }

    fn detect_integrity(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            if let Ok(maps) = std::fs::read_to_string("/proc/self/maps") {
                return maps.contains("frida") || maps.contains("xposed");
            }
        }
        false
    }
}

struct VariantSelector {
    last_index: Option<usize>,
    use_counts: std::collections::HashMap<usize, u32>,
}

impl VariantSelector {
    fn new() -> Self {
        VariantSelector {
            last_index: None,
            use_counts: std::collections::HashMap::new(),
        }
    }

    fn select(&mut self, count: usize) -> usize {
        assert!(count > 0, "no variants available");
        if count == 1 { return 0; }

        let candidates: Vec<usize> = (0..count)
            .filter(|&i| self.last_index != Some(i))
            .collect();
        let pool = if candidates.is_empty() { (0..count).collect() } else { candidates };

        let min_use = pool.iter().map(|i| self.use_counts.get(i).copied().unwrap_or(0)).min().unwrap_or(0);
        let least_used: Vec<usize> = pool.into_iter()
            .filter(|i| self.use_counts.get(i).copied().unwrap_or(0) == min_use)
            .collect();

        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let chosen = least_used[now.subsec_nanos() as usize % least_used.len()];

        self.last_index = Some(chosen);
        *self.use_counts.entry(chosen).or_insert(0) += 1;

        chosen
    }
}
