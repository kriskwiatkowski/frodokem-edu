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

pub mod ekem;
pub mod kem;
pub mod matrix;
pub mod noise;
pub mod pack;
pub mod params;
pub mod rng;

pub use ekem::{decaps as efrodo_decaps, keypair_enc as efrodo_keypair_enc};
pub use kem::{decaps as frodo_decaps, encaps as frodo_encaps, keypair as frodo_keypair};
pub use params::*;
