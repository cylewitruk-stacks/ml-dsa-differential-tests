// Copyright (C) 2026 Stacks Open Internet Foundation
// SPDX-License-Identifier: GPL-3.0-or-later

//! One-shot JSON adapter for the two native Rust implementations.

use std::io::Read;
use std::{env, io};

use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use ml_dsa::signature::rand_core::{utils, TryCryptoRng, TryRng};
use ml_dsa::{
    EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature,
    VerifyingKey,
};
use serde::Deserialize;
use serde_json::{json, Value};

/// Inputs are raw FIPS 204 octet strings encoded as hex in transit.
#[derive(Deserialize)]
struct Message {
    /// Unhashed external message.
    #[serde(with = "hex::serde")]
    message: Vec<u8>,
    /// Binary domain-separation context.
    #[serde(with = "hex::serde")]
    context: Vec<u8>,
}

/// Exactly 32 signing coins supplied by a test case.
#[derive(Deserialize)]
struct Coins(#[serde(with = "hex::serde")] [u8; 32]);

/// Test-only RNG that reads the supplied coins once, in order.
struct VectorRng<'a>(&'a [u8]);

impl TryRng for VectorRng<'_> {
    type Error = io::Error;

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> io::Result<()> {
        self.0.read_exact(dst)
    }

    fn try_next_u32(&mut self) -> io::Result<u32> {
        utils::next_word_via_fill(self)
    }

    fn try_next_u64(&mut self) -> io::Result<u64> {
        utils::next_word_via_fill(self)
    }
}

impl TryCryptoRng for VectorRng<'_> {}

/// Each batch uses one parameter set and preserves request order.
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
enum Request {
    /// Generate keys and sign the supplied input.
    Sign {
        /// Key-generation seed.
        #[serde(with = "hex::serde")]
        seed: [u8; 32],
        /// Supplied coins select hedged signing, including when all bytes are zero.
        rnd: Option<Coins>,
        /// External message and context.
        #[serde(flatten)]
        input: Message,
    },
    /// Decode the public inputs and check the signature.
    Verify {
        /// Packed public key from the producer.
        #[serde(with = "hex::serde")]
        pk: Vec<u8>,
        /// Packed signature to verify.
        #[serde(with = "hex::serde")]
        sig: Vec<u8>,
        /// External message and context.
        #[serde(flatten)]
        input: Message,
    },
}

/// Return the canonical expanded key encodings alongside the signature.
fn signed(pk: impl AsRef<[u8]>, sk: impl AsRef<[u8]>, sig: impl AsRef<[u8]>) -> Value {
    json!({ "pk": hex::encode(pk), "sk": hex::encode(sk), "sig": hex::encode(sig) })
}

/// Run one request with RustCrypto's parameter-independent API.
fn rustcrypto<P: MlDsaParams>(request: Request) -> Value {
    match request {
        Request::Sign { seed, rnd, input } => {
            let sk = ExpandedSigningKey::<P>::from_seed(&seed.into());
            let result = match rnd {
                Some(coins) => {
                    sk.sign_randomized(&input.message, &input.context, &mut VectorRng(&coins.0))
                }
                None => sk.sign_deterministic(&input.message, &input.context),
            };
            let sig = match result {
                Ok(sig) => sig,
                Err(_) if input.context.len() > 255 => return Value::Null,
                Err(err) => panic!("signing failed: {err}"),
            };
            // The differential checks compare the FIPS skEncode output across providers.
            #[allow(deprecated)]
            let expanded = sk.to_expanded();
            signed(sk.verifying_key().encode(), expanded, sig.encode())
        }
        Request::Verify { pk, sig, input } => {
            let Ok(key) = EncodedVerifyingKey::<P>::try_from(pk.as_slice()) else {
                return json!(false);
            };
            let Ok(signature) = Signature::<P>::try_from(sig.as_slice()) else {
                return json!(false);
            };
            json!(VerifyingKey::decode(&key).verify_with_context(
                &input.message,
                &input.context,
                &signature
            ))
        }
    }
}

/// fips204 exports a separate module with fixed-size array types for each parameter set.
macro_rules! fips204_request {
    ($module:ident, $request:expr) => {{
        match $request {
            Request::Sign { seed, rnd, input } => {
                let (pk, sk) = $module::KG::keygen_from_seed(&seed);
                let coins = rnd.unwrap_or(Coins([0; 32]));
                match sk.try_sign_with_seed(&coins.0, &input.message, &input.context) {
                    Ok(sig) => signed(pk.into_bytes(), sk.into_bytes(), sig),
                    Err("ML-DSA.Sign: ctx too long") => Value::Null,
                    Err(err) => panic!("signing failed: {err}"),
                }
            }
            Request::Verify { pk, sig, input } => {
                let valid = pk
                    .try_into()
                    .ok()
                    .and_then(|bytes| $module::PublicKey::try_from_bytes(bytes).ok())
                    .zip(sig.as_slice().try_into().ok())
                    .is_some_and(|(key, signature)| {
                        key.verify(&input.message, signature, &input.context)
                    });
                json!(valid)
            }
        }
    }};
}

/// Dispatch a batch to the implementation and parameter set selected by the driver.
fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    let [backend, level] = args.as_slice() else {
        panic!("expected BACKEND LEVEL")
    };
    let requests: Vec<Request> = serde_json::from_reader(io::stdin().lock()).unwrap();
    let answers: Vec<_> = requests
        .into_iter()
        .map(|request| match (backend.as_str(), level.as_str()) {
            ("rustcrypto", "44") => rustcrypto::<MlDsa44>(request),
            ("rustcrypto", "65") => rustcrypto::<MlDsa65>(request),
            ("rustcrypto", "87") => rustcrypto::<MlDsa87>(request),
            ("fips204", "44") => fips204_request!(ml_dsa_44, request),
            ("fips204", "65") => fips204_request!(ml_dsa_65, request),
            ("fips204", "87") => fips204_request!(ml_dsa_87, request),
            _ => panic!("unknown backend or parameter set"),
        })
        .collect();
    serde_json::to_writer(io::stdout().lock(), &answers).unwrap();
}
