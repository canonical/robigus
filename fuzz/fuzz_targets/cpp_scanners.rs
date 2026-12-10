//! Fuzz target: exercises all five `cpp` static parsers (`CMake`, `Meson`,
//! `Autotools` `configure.ac` + `configure`, `Make`, and `#include` header
//! scanning) on arbitrary byte sequences, verifying they never panic and every
//! emitted constraint/identifier satisfies store invariants (spec §8.2, §16).

#![no_main]

use libfuzzer_sys::fuzz_target;
use robigus::analyzers::{fuzz_cpp_parsers, fuzz_subagent_verifiers};

fuzz_target!(|data: &[u8]| {
    fuzz_cpp_parsers(data);
    fuzz_subagent_verifiers(data);
});
