// FrodoKEM: Learning with Errors Key Encapsulation
//
// Rust implementation of FrodoKEM and eFrodoKEM for all three NIST security
// levels (640 / 976 / 1344) and both matrix-A generation methods (AES-128
// and SHAKE-128).  All twelve parameter sets pass the official Known-Answer
// Tests (KAT) from the NIST PQC submission package.
//
// Public API surface:
//   kem::keypair  / kem::encaps  / kem::decaps     — FrodoKEM
//   ekem::keypair_enc            / ekem::decaps    — eFrodoKEM (ephemeral)
//
// Parameter-set constants are re-exported at crate root (e.g. FRODO640_AES).

pub mod params;
pub mod rng;
pub mod noise;
pub mod pack;
pub mod matrix;
pub mod kem;
pub mod ekem;

pub use params::*;
pub use kem::{keypair as frodo_keypair, encaps as frodo_encaps, decaps as frodo_decaps};
pub use ekem::{keypair_enc as efrodo_keypair_enc, decaps as efrodo_decaps};
