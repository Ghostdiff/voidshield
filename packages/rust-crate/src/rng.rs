use sha2::{Sha256, Digest};

pub struct SeededRng {
    state: u64,
}

impl SeededRng {
    pub fn new(seed: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(seed.as_bytes());
        let hash = hasher.finalize();

        let mut state = 0u64;
        for i in 0..8 {
            state |= (hash[i] as u64) << (i * 8);
        }
        if state == 0 { state = 0x12345678ABCDEF01; }

        SeededRng { state }
    }

    pub fn next(&mut self) -> f64 {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        (self.state as f64) / (u64::MAX as f64)
    }

    pub fn next_int(&mut self, bound: usize) -> usize {
        (self.next() * bound as f64) as usize % bound
    }

    pub fn chance(&mut self, probability: f64) -> bool {
        self.next() < probability
    }
}
