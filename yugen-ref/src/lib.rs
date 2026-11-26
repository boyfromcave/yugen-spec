//! Proof-free reference implementation of the Yugen protocol specification,
//! version 0.4 (`spec/yugen-protocol.md`). Section numbers in comments refer to
//! that document. Nothing here is constant-time; this crate is a reference
//! for vectors and conformance, not a wallet.

pub mod address;
pub mod block;
pub mod bundle;
pub mod exit;
pub mod falcon;
pub mod hash;
pub mod hostidx;
pub mod keys;
pub mod note;
pub mod package;
pub mod params;
pub mod registry;
pub mod request;
pub mod safety;
pub mod statement;
pub mod transfer;
pub mod tree;
#[cfg(feature = "sign")]
pub mod vectors;
#[cfg(feature = "sign")]
pub mod vectors_bundle;
pub mod wallet;

pub use hash::B32;
