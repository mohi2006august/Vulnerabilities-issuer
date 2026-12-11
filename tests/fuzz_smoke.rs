//! Runs every fuzz entry point over the seed corpus in `fuzz/seeds` and
//! deterministic mutations of it, so parser panics are caught on stable Rust in
//! CI (`cargo test --all-features`). Coverage-guided fuzzing uses `cargo fuzz`;
//! see `fuzz/README.md`.
#![cfg(feature = "fuzzing")]

use std::path::Path;

use bugraiser::fuzzing;

const MUTATIONS_PER_SEED: usize = 300;

/// A fuzz target's name (its folder in `fuzz/seeds`) and entry point.
type Target = (&'static str, fn(&[u8]));

/// xorshift64: deterministic, so any failure reproduces.
struct Mutator(u64);

impl Mutator {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn mutate(&mut self, seed: &[u8]) -> Vec<u8> {
        const INTERESTING: [u8; 10] = [b'{', b'}', b'"', b'\\', b'\n', b'%', b'@', b':', 0xff, 0];
        let mut data = seed.to_vec();
        for _ in 0..=self.next() % 4 {
            let position = (self.next() % (data.len() as u64 + 1)) as usize;
            match self.next() % 5 {
                0 if position < data.len() => data[position] ^= 1 << (self.next() % 8),
                1 => data.insert(position, self.next() as u8),
                2 if position < data.len() => {
                    data.remove(position);
                }
                3 => data.truncate(position),
                _ => data.insert(position, INTERESTING[(self.next() % 10) as usize]),
            }
        }
        data
    }
}

#[test]
fn fuzz_entry_points_survive_seeds_and_mutations() {
    let targets: [Target; 6] = [
        ("packages", fuzzing::packages),
        ("tool_reports", fuzzing::tool_reports),
        ("sbom", fuzzing::sbom),
        ("web", fuzzing::web),
        ("text_handling", fuzzing::text_handling),
        ("imports", fuzzing::imports),
    ];
    for (name, entry) in targets {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fuzz/seeds")
            .join(name);
        let mut seeds = std::fs::read_dir(&directory)
            .unwrap()
            .map(|file| std::fs::read(file.unwrap().path()).unwrap())
            .collect::<Vec<_>>();
        assert!(!seeds.is_empty(), "no seeds for {name}");
        seeds.push(Vec::new());
        let mut mutator = Mutator(0x9e37_79b9_7f4a_7c15);
        for seed in &seeds {
            let inputs = std::iter::once(seed.clone())
                .chain((0..MUTATIONS_PER_SEED).map(|_| mutator.mutate(seed)))
                .collect::<Vec<_>>();
            for input in inputs {
                if std::panic::catch_unwind(|| entry(&input)).is_err() {
                    panic!("{name} panicked on {:?}", String::from_utf8_lossy(&input));
                }
            }
        }
    }
}
