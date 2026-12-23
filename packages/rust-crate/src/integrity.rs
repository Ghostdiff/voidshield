use sha2::{Sha256, Digest};

/// Compute a SHA-256 hash for integrity verification.
pub fn compute_hash(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Verify data against a known hash.
pub fn verify_hash(data: &[u8], expected: &[u8; 32]) -> bool {
    let actual = compute_hash(data);
    constant_time_eq(&actual, expected)
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}
