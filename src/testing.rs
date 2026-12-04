//! Test helpers shared by the parser tests.

/// Deterministic variations of `seed` for checking that a parser never
/// panics on hostile input: every truncation, single-byte changes, and runs
/// of random bytes. A small xorshift keeps the cases the same on every run.
pub(crate) fn mutations(seed: &[u8]) -> Vec<Vec<u8>> {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut cases: Vec<Vec<u8>> = (0..=seed.len()).map(|end| seed[..end].to_vec()).collect();
    for _ in 0..2_000 {
        let mut case = seed.to_vec();
        if !case.is_empty() {
            for _ in 0..1 + next() % 4 {
                let at = (next() as usize) % case.len();
                case[at] = next() as u8;
            }
        }
        cases.push(case);
    }
    for len in [1usize, 4, 16, 64, 300] {
        cases.push((0..len).map(|_| next() as u8).collect());
    }
    cases
}
