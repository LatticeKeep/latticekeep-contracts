#![cfg(test)]

extern crate std;

use std::vec::Vec as StdVec;

use soroban_sdk::testutils::Events;
use soroban_sdk::xdr::ToXdr;
use soroban_sdk::{vec, Bytes, Env};

use crate::{
    MlDsaSignatureData, MlDsaVerifier, MlDsaVerifierClient, VerifierError, MLDSA44_SIG_LEN,
};

use ml_dsa::{Generate, MlDsa44, MlDsa65, MlDsa87, SigningKey};
use sha2::{Digest, Sha256};

fn setup_verifier(env: &Env, context: &[u8]) -> MlDsaVerifierClient<'static> {
    let context_bytes = Bytes::from_slice(env, context);
    let contract_id = env.register(MlDsaVerifier, (context_bytes,));
    MlDsaVerifierClient::new(env, &contract_id)
}

fn make_sig_data_xdr(env: &Env, public_key: &[u8], signature: &[u8]) -> Bytes {
    let sig_data = MlDsaSignatureData {
        public_key: Bytes::from_slice(env, public_key),
        signature: Bytes::from_slice(env, signature),
    };
    sig_data.to_xdr(env)
}

fn sha256_hash(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

struct MlDsa44Keys {
    pk_bytes: StdVec<u8>,
    pk_hash: [u8; 32],
    sk: SigningKey<MlDsa44>,
}

fn gen_mldsa44() -> MlDsa44Keys {
    let sk = SigningKey::<MlDsa44>::generate();
    let vk: &ml_dsa::VerifyingKey<MlDsa44> = sk.as_ref();
    let encoded = vk.encode();
    let pk_bytes: StdVec<u8> = AsRef::<[u8]>::as_ref(&encoded).to_vec();
    let pk_hash = sha256_hash(&pk_bytes);
    MlDsa44Keys {
        pk_bytes,
        pk_hash,
        sk,
    }
}

fn sign44(sk: &SigningKey<MlDsa44>, message: &[u8], context: &[u8]) -> StdVec<u8> {
    let expanded = sk.expanded_key();
    let sig = expanded
        .sign_deterministic(message, context)
        .expect("signing failed");
    let encoded = sig.encode();
    AsRef::<[u8]>::as_ref(&encoded).to_vec()
}

struct MlDsa65Keys {
    pk_bytes: StdVec<u8>,
    pk_hash: [u8; 32],
    sk: SigningKey<MlDsa65>,
}

fn gen_mldsa65() -> MlDsa65Keys {
    let sk = SigningKey::<MlDsa65>::generate();
    let vk: &ml_dsa::VerifyingKey<MlDsa65> = sk.as_ref();
    let encoded = vk.encode();
    let pk_bytes: StdVec<u8> = AsRef::<[u8]>::as_ref(&encoded).to_vec();
    let pk_hash = sha256_hash(&pk_bytes);
    MlDsa65Keys {
        pk_bytes,
        pk_hash,
        sk,
    }
}

fn sign65(sk: &SigningKey<MlDsa65>, message: &[u8], context: &[u8]) -> StdVec<u8> {
    let expanded = sk.expanded_key();
    let sig = expanded
        .sign_deterministic(message, context)
        .expect("signing failed");
    let encoded = sig.encode();
    AsRef::<[u8]>::as_ref(&encoded).to_vec()
}

struct MlDsa87Keys {
    pk_bytes: StdVec<u8>,
    pk_hash: [u8; 32],
    sk: SigningKey<MlDsa87>,
}

fn gen_mldsa87() -> MlDsa87Keys {
    let sk = SigningKey::<MlDsa87>::generate();
    let vk: &ml_dsa::VerifyingKey<MlDsa87> = sk.as_ref();
    let encoded = vk.encode();
    let pk_bytes: StdVec<u8> = AsRef::<[u8]>::as_ref(&encoded).to_vec();
    let pk_hash = sha256_hash(&pk_bytes);
    MlDsa87Keys {
        pk_bytes,
        pk_hash,
        sk,
    }
}

fn sign87(sk: &SigningKey<MlDsa87>, message: &[u8], context: &[u8]) -> StdVec<u8> {
    let expanded = sk.expanded_key();
    let sig = expanded
        .sign_deterministic(message, context)
        .expect("signing failed");
    let encoded = sig.encode();
    AsRef::<[u8]>::as_ref(&encoded).to_vec()
}

// ========== Constructor Tests ==========

#[test]
fn test_constructor_valid_context() {
    let env = Env::default();
    let client = setup_verifier(&env, b"latticekeep-mldsa-v1");
    let ctx = client.context();
    assert_eq!(ctx, Bytes::from_slice(&env, b"latticekeep-mldsa-v1"));
}

#[test]
fn test_constructor_min_context() {
    let env = Env::default();
    let client = setup_verifier(&env, b"x");
    assert_eq!(client.context(), Bytes::from_slice(&env, b"x"));
}

#[test]
fn test_constructor_max_context() {
    let env = Env::default();
    let ctx_bytes = [b'a'; 64];
    let client = setup_verifier(&env, &ctx_bytes);
    assert_eq!(client.context(), Bytes::from_slice(&env, &ctx_bytes));
}

#[test]
#[should_panic]
fn test_constructor_empty_context_fails() {
    let env = Env::default();
    let context_bytes = Bytes::from_slice(&env, b"");
    env.register(MlDsaVerifier, (context_bytes,));
}

#[test]
#[should_panic]
fn test_constructor_too_long_context_fails() {
    let env = Env::default();
    let ctx_bytes = [b'a'; 65];
    let context_bytes = Bytes::from_slice(&env, &ctx_bytes);
    env.register(MlDsaVerifier, (context_bytes,));
}

// ========== Canonicalize Tests ==========

#[test]
fn test_canonicalize_key_valid() {
    let env = Env::default();
    let client = setup_verifier(&env, b"test-ctx");
    let key = Bytes::from_slice(&env, &[0u8; 32]);
    let result = client.canonicalize_key(&key);
    assert_eq!(result, key);
}

#[test]
fn test_canonicalize_key_wrong_length() {
    let env = Env::default();
    let client = setup_verifier(&env, b"test-ctx");
    let key = Bytes::from_slice(&env, &[0u8; 31]);
    let result = client.try_canonicalize_key(&key);
    assert_eq!(result, Err(Ok(VerifierError::InvalidKeyDataLength)));
}

#[test]
fn test_batch_canonicalize_key_valid() {
    let env = Env::default();
    let client = setup_verifier(&env, b"test-ctx");
    let key1 = Bytes::from_slice(&env, &[1u8; 32]);
    let key2 = Bytes::from_slice(&env, &[2u8; 32]);
    let keys = vec![&env, key1.clone(), key2.clone()];
    let result = client.batch_canonicalize_key(&keys);
    assert_eq!(result.len(), 2);
    assert_eq!(result.get(0).unwrap(), key1);
    assert_eq!(result.get(1).unwrap(), key2);
}

#[test]
fn test_batch_canonicalize_key_one_invalid() {
    let env = Env::default();
    let client = setup_verifier(&env, b"test-ctx");
    let valid_key = Bytes::from_slice(&env, &[1u8; 32]);
    let invalid_key = Bytes::from_slice(&env, &[2u8; 16]);
    let keys = vec![&env, valid_key, invalid_key];
    let result = client.try_batch_canonicalize_key(&keys);
    assert_eq!(result, Err(Ok(VerifierError::InvalidKeyDataLength)));
}

// ========== Verify: Invalid Key Data Length ==========

#[test]
fn test_verify_invalid_key_data_length() {
    let env = Env::default();
    let client = setup_verifier(&env, b"test-ctx");
    let payload = Bytes::from_slice(&env, b"test-payload");
    let short_key = Bytes::from_slice(&env, &[0u8; 16]);
    let sig_data = make_sig_data_xdr(&env, &[0u8; 1312], &[0u8; 2420]);

    let result = client.try_verify(&payload, &short_key, &sig_data);
    assert_eq!(result, Err(Ok(VerifierError::InvalidKeyDataLength)));
}

// ========== Verify: Malformed XDR ==========

#[test]
fn test_verify_malformed_xdr() {
    let env = Env::default();
    let client = setup_verifier(&env, b"test-ctx");
    let payload = Bytes::from_slice(&env, b"test-payload");
    let key = Bytes::from_slice(&env, &[0u8; 32]);
    let bad_xdr = Bytes::from_slice(&env, b"not-valid-xdr");

    let result = client.try_verify(&payload, &key, &bad_xdr);
    assert!(result.is_err());
}

// ========== Verify: Mismatched PK/Sig Lengths ==========

#[test]
fn test_verify_mismatched_pk_sig_lengths() {
    let env = Env::default();
    let client = setup_verifier(&env, b"test-ctx");
    let payload = Bytes::from_slice(&env, b"test-payload");
    let key = Bytes::from_slice(&env, &[0u8; 32]);
    let sig_data = make_sig_data_xdr(&env, &[0u8; 1312], &[0u8; 3309]);

    let result = client.try_verify(&payload, &key, &sig_data);
    assert_eq!(result, Err(Ok(VerifierError::InvalidKeyOrSignatureLength)));
}

#[test]
fn test_verify_completely_wrong_lengths() {
    let env = Env::default();
    let client = setup_verifier(&env, b"test-ctx");
    let payload = Bytes::from_slice(&env, b"test-payload");
    let key = Bytes::from_slice(&env, &[0u8; 32]);
    let sig_data = make_sig_data_xdr(&env, &[0u8; 100], &[0u8; 200]);

    let result = client.try_verify(&payload, &key, &sig_data);
    assert_eq!(result, Err(Ok(VerifierError::InvalidKeyOrSignatureLength)));
}

// ========== Verify: Wrong Key Hash Returns false ==========

#[test]
fn test_verify_wrong_key_hash_returns_false() {
    let env = Env::default();
    let client = setup_verifier(&env, b"test-ctx");

    let keys = gen_mldsa44();

    let wrong_hash = [0xFFu8; 32];
    let key_data = Bytes::from_slice(&env, &wrong_hash);
    let payload = Bytes::from_slice(&env, b"test-payload");
    let sig_data = make_sig_data_xdr(&env, &keys.pk_bytes, &[0u8; MLDSA44_SIG_LEN as usize]);

    let result = client.verify(&payload, &key_data, &sig_data);
    assert!(!result);
}

// ========== Verify: ML-DSA-44 Valid Signature ==========

#[test]
fn test_verify_mldsa44_valid() {
    let env = Env::default();
    let context = b"latticekeep-mldsa-v1";
    let client = setup_verifier(&env, context);

    let keys = gen_mldsa44();
    let sig_bytes = sign44(&keys.sk, b"hello-soroban", context);

    let payload = Bytes::from_slice(&env, b"hello-soroban");
    let key_data = Bytes::from_slice(&env, &keys.pk_hash);
    let sig_data = make_sig_data_xdr(&env, &keys.pk_bytes, &sig_bytes);

    let result = client.verify(&payload, &key_data, &sig_data);
    assert!(result);
}

// ========== Verify: ML-DSA-65 Valid Signature ==========

#[test]
fn test_verify_mldsa65_valid() {
    let env = Env::default();
    let context = b"latticekeep-mldsa-v1";
    let client = setup_verifier(&env, context);

    let keys = gen_mldsa65();
    let sig_bytes = sign65(&keys.sk, b"hello-soroban-65", context);

    let payload = Bytes::from_slice(&env, b"hello-soroban-65");
    let key_data = Bytes::from_slice(&env, &keys.pk_hash);
    let sig_data = make_sig_data_xdr(&env, &keys.pk_bytes, &sig_bytes);

    let result = client.verify(&payload, &key_data, &sig_data);
    assert!(result);
}

// ========== Verify: ML-DSA-87 Valid Signature ==========

#[test]
fn test_verify_mldsa87_valid() {
    let env = Env::default();
    let context = b"latticekeep-mldsa-v1";
    let client = setup_verifier(&env, context);

    let keys = gen_mldsa87();
    let sig_bytes = sign87(&keys.sk, b"hello-soroban-87", context);

    let payload = Bytes::from_slice(&env, b"hello-soroban-87");
    let key_data = Bytes::from_slice(&env, &keys.pk_hash);
    let sig_data = make_sig_data_xdr(&env, &keys.pk_bytes, &sig_bytes);

    let result = client.verify(&payload, &key_data, &sig_data);
    assert!(result);
}

// ========== Verify: Tampered Signature Traps ==========

#[test]
#[should_panic(expected = "Error(Crypto, InvalidInput)")]
fn test_verify_mldsa44_tampered_signature_traps() {
    let env = Env::default();
    let context = b"latticekeep-mldsa-v1";
    let client = setup_verifier(&env, context);

    let keys = gen_mldsa44();
    let mut sig_bytes = sign44(&keys.sk, b"original-message", context);
    sig_bytes[0] ^= 0xFF;

    let payload = Bytes::from_slice(&env, b"original-message");
    let key_data = Bytes::from_slice(&env, &keys.pk_hash);
    let sig_data = make_sig_data_xdr(&env, &keys.pk_bytes, &sig_bytes);

    client.verify(&payload, &key_data, &sig_data);
}

// ========== Verify: Wrong Context Traps ==========

#[test]
#[should_panic(expected = "Error(Crypto, InvalidInput)")]
fn test_verify_wrong_context_traps() {
    let env = Env::default();
    let contract_context = b"latticekeep-mldsa-v1";
    let client = setup_verifier(&env, contract_context);

    let keys = gen_mldsa44();
    let wrong_context = b"wrong-context-string";
    let sig_bytes = sign44(&keys.sk, b"test-message", wrong_context);

    let payload = Bytes::from_slice(&env, b"test-message");
    let key_data = Bytes::from_slice(&env, &keys.pk_hash);
    let sig_data = make_sig_data_xdr(&env, &keys.pk_bytes, &sig_bytes);

    client.verify(&payload, &key_data, &sig_data);
}

// ========== Event Emission ==========

#[test]
fn test_constructor_emits_event() {
    let env = Env::default();
    let context = b"latticekeep-mldsa-v1";
    let context_bytes = Bytes::from_slice(&env, context);
    env.register(MlDsaVerifier, (context_bytes.clone(),));

    let events = env.events().all();
    let xdr_events = events.events();
    assert!(!xdr_events.is_empty());
}

// ========== Cross-Runtime Test Vector Verification ==========

#[derive(serde::Deserialize)]
struct TestVector {
    level: std::string::String,
    context: std::string::String,
    message: std::string::String,
    public_key_hex: std::string::String,
    public_key_hash_hex: std::string::String,
    signature_hex: std::string::String,
    valid: bool,
    #[allow(dead_code)]
    description: std::string::String,
}

#[derive(serde::Deserialize)]
struct TestVectors {
    #[allow(dead_code)]
    schema_version: std::string::String,
    vectors: StdVec<TestVector>,
}

#[test]
fn test_cross_runtime_vectors() {
    let json_str = include_str!("../../../vectors/mldsa-test-vectors.json");
    let test_vectors: TestVectors =
        serde_json::from_str(json_str).expect("Failed to parse vectors");

    for vector in &test_vectors.vectors {
        let env = Env::default();
        let client = setup_verifier(&env, vector.context.as_bytes());

        let pk_bytes = hex::decode(&vector.public_key_hex).expect("bad pk hex");
        let pk_hash_bytes = hex::decode(&vector.public_key_hash_hex).expect("bad hash hex");
        let sig_bytes = hex::decode(&vector.signature_hex).expect("bad sig hex");

        let payload = Bytes::from_slice(&env, vector.message.as_bytes());
        let key_data = Bytes::from_slice(&env, &pk_hash_bytes);
        let sig_data = make_sig_data_xdr(&env, &pk_bytes, &sig_bytes);

        if vector.valid {
            let result = client.verify(&payload, &key_data, &sig_data);
            assert!(
                result,
                "Expected valid vector to verify: {} (level={}, context={})",
                vector.description, vector.level, vector.context
            );
        } else {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                client.verify(&payload, &key_data, &sig_data)
            }));
            assert!(
                result.is_err(),
                "Expected tampered vector to trap: {} (level={}, context={})",
                vector.description,
                vector.level,
                vector.context
            );
        }
    }
}
