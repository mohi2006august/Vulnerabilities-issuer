# Fuzzing

Coverage-guided fuzz targets (cargo-fuzz and libFuzzer) for every parser of untrusted input. Each target calls an entry point in `bugraiser::fuzzing`, which exists only with the `fuzzing` feature.

| Target | Input |
|---|---|
| `packages` | Lockfiles (the first byte selects the format), OS package lists, os-release, stored package components |
| `tool_reports` | SARIF, Trivy JSON, gitleaks JSON |
| `sbom` | CycloneDX and SPDX JSON, package URLs |
| `web` | Certificates (DER), security.txt, robots.txt, redirect locations, response headers |
| `text_handling` | Redaction, Markdown and terminal escaping, report completeness checks, CVSS vectors, targets |
| `imports` | Authorization files and scope checks, configuration files, imported finding JSON |

## Run

```sh
rustup toolchain install nightly
cargo install cargo-fuzz
cargo +nightly fuzz run sbom fuzz/corpus/sbom fuzz/seeds/sbom -- -max_total_time=60
```

New inputs go to the first directory (`fuzz/corpus`, git-ignored); `fuzz/seeds` holds the committed seed corpus.

On Windows with MSVC, the default instrumentation does not link. Add `-s address` and put the folder that holds `clang_rt.asan_dynamic-x86_64.dll` on `PATH`. In Visual Studio Build Tools that folder is `VC\Tools\MSVC\<version>\bin\Hostx64\x64`.

## Crashes

A crashing input is saved in `fuzz/artifacts/<target>/`. Reproduce it with `cargo +nightly fuzz run <target> <file>`, fix the parser, and add the input to `fuzz/seeds/<target>/` so the regression stays covered.

## Without nightly

`cargo test --all-features` runs `tests/fuzz_smoke.rs`, which replays the seeds and deterministic mutations of them through the same entry points on stable Rust. CI also runs each target for two minutes on every pull request and weekly.
