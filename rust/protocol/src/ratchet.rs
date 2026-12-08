//
// Copyright 2020 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

mod keys;
mod params;

use libsignal_core::derive_arrays;
use rand::{CryptoRng, Rng};

pub(crate) use self::keys::{ChainKey, MessageKeyGenerator, RootKey};
pub use self::params::{AliceSignalProtocolParameters, BobSignalProtocolParameters};
use crate::protocol::{CIPHERTEXT_MESSAGE_CURRENT_VERSION, CIPHERTEXT_MESSAGE_PRE_KYBER_VERSION};
use crate::state::SessionState;
use crate::{IdentityKey, IdentityKeyPair, KeyPair, PublicKey, Result, SessionRecord, SignalProtocolError, consts};

type InitialPQRKey = [u8; 32];

fn derive_keys(secret_input: &[u8]) -> (RootKey, ChainKey, InitialPQRKey) {
    derive_keys_with_label(
        b"WhisperText_X25519_SHA-256_CRYSTALS-KYBER-1024",
        secret_input,
    )
}

// KC-COMPAT: X3DH (v1) uses the original "WhisperText" label and 64-byte output.
fn derive_keys_x3dh(secret_input: &[u8]) -> (RootKey, ChainKey) {
    let output = hkdf::Hkdf::<sha2::Sha256>::new(None, secret_input);
    let mut okm = [0u8; 64];
    output.expand(b"WhisperText", &mut okm).expect("valid length");
    let root_key = RootKey::new(okm[..32].try_into().unwrap());
    let chain_key = ChainKey::new(okm[32..64].try_into().unwrap(), 0);
    (root_key, chain_key)
}

fn derive_keys_with_label(label: &[u8], secret_input: &[u8]) -> (RootKey, ChainKey, InitialPQRKey) {
    let (root_key_bytes, chain_key_bytes, pqr_bytes) = derive_arrays(|bytes| {
        hkdf::Hkdf::<sha2::Sha256>::new(None, secret_input)
            .expand(label, bytes)
            .expect("valid length")
    });

    let root_key = RootKey::new(root_key_bytes);
    let chain_key = ChainKey::new(chain_key_bytes, 0);
    let pqr_key: InitialPQRKey = pqr_bytes;

    (root_key, chain_key, pqr_key)
}

fn spqr_chain_params(self_connection: bool) -> spqr::ChainParams {
    #[allow(clippy::needless_update)]
    spqr::ChainParams {
        max_jump: if self_connection {
            u32::MAX
        } else {
            consts::MAX_FORWARD_JUMPS.try_into().expect("should be <4B")
        },
        max_ooo_keys: consts::MAX_MESSAGE_KEYS.try_into().expect("should be <4B"),
        ..Default::default()
    }
}

pub(crate) fn initialize_alice_session<R: Rng + CryptoRng>(
    parameters: &AliceSignalProtocolParameters,
    mut csprng: &mut R,
) -> Result<SessionState> {
    let local_identity = parameters.our_identity_key_pair().identity_key();

    let mut secrets = Vec::with_capacity(32 * 6);

    secrets.extend_from_slice(&[0xFFu8; 32]); // "discontinuity bytes"

    let our_base_private_key = parameters.our_base_key_pair().private_key;

    secrets.extend_from_slice(
        &parameters
            .our_identity_key_pair()
            .private_key()
            .calculate_agreement(parameters.their_signed_pre_key())?,
    );

    secrets.extend_from_slice(
        &our_base_private_key.calculate_agreement(parameters.their_identity_key().public_key())?,
    );

    secrets.extend_from_slice(
        &our_base_private_key.calculate_agreement(parameters.their_signed_pre_key())?,
    );

    if let Some(their_one_time_prekey) = parameters.their_one_time_pre_key() {
        secrets
            .extend_from_slice(&our_base_private_key.calculate_agreement(their_one_time_prekey)?);
    }

    let kyber_ciphertext = {
        let (ss, ct) = parameters.their_kyber_pre_key().encapsulate(&mut csprng)?;
        secrets.extend_from_slice(ss.as_ref());
        ct
    };

    let (root_key, chain_key, pqr_key) = derive_keys(&secrets);

    let sending_ratchet_key = KeyPair::generate(&mut csprng);
    let (sending_chain_root_key, sending_chain_chain_key, sending_address_seed) = root_key
        .create_chain_with_address_seed(
            parameters.their_ratchet_key(),
            &sending_ratchet_key.private_key,
        )?;

    let self_session = local_identity == parameters.their_identity_key();
    let pqr_state = spqr::initial_state(spqr::Params {
        auth_key: &pqr_key,
        version: spqr::Version::V1,
        direction: spqr::Direction::A2B,
        // Set min_version to V0 (allow fallback to no PQR at all) while
        // there are clients that don't speak PQR.  Once all clients speak
        // PQR, we can up this to V1 to require that all subsequent sessions
        // use at least V1.
        min_version: spqr::Version::V0,
        chain_params: spqr_chain_params(self_session),
    })
    .map_err(|e| {
        // Since this is an error associated with the initial creation of the state,
        // it must be a problem with the arguments provided.
        SignalProtocolError::InvalidArgument(format!(
            "post-quantum ratchet: error creating initial A2B state: {e}"
        ))
    })?;

    let mut session = SessionState::new(
        CIPHERTEXT_MESSAGE_CURRENT_VERSION,
        local_identity,
        parameters.their_identity_key(),
        &sending_chain_root_key,
        &parameters.our_base_key_pair().public_key,
        pqr_state,
    )
    .with_receiver_chain(parameters.their_ratchet_key(), &chain_key)
    .with_sender_chain(&sending_ratchet_key, &sending_chain_chain_key);
    // KC-ADDR-V2: Alice's first receive address comes from her first chain.
    session.set_sender_chain_address_seed(&sending_address_seed);

    session.set_kyber_ciphertext(kyber_ciphertext);

    Ok(session)
}

pub(crate) fn initialize_alice_session_x3dh<R: Rng + CryptoRng>(
    our_identity_key_pair: &IdentityKeyPair, our_base_key_pair: &KeyPair,
    their_identity_key: &IdentityKey, their_signed_pre_key: PublicKey,
    their_one_time_pre_key: Option<PublicKey>, mut csprng: &mut R,
) -> Result<SessionState> {
    let local_identity = our_identity_key_pair.identity_key();
    let mut secrets = Vec::with_capacity(32 * 5);
    secrets.extend_from_slice(&[0xFFu8; 32]);
    let our_base_private_key = our_base_key_pair.private_key;
    secrets.extend_from_slice(&our_identity_key_pair.private_key().calculate_agreement(&their_signed_pre_key)?);
    secrets.extend_from_slice(&our_base_private_key.calculate_agreement(their_identity_key.public_key())?);
    secrets.extend_from_slice(&our_base_private_key.calculate_agreement(&their_signed_pre_key)?);
    if let Some(their_otpk) = their_one_time_pre_key {
        secrets.extend_from_slice(&our_base_private_key.calculate_agreement(&their_otpk)?);
    }
    // KC-COMPAT: Use old "WhisperText" HKDF label for X3DH compatibility with v1.
    let (root_key, chain_key) = derive_keys_x3dh(&secrets);
    let pqr_key: [u8; 32] = [0u8; 32]; // dummy, not used for X3DH
    let sending_ratchet_key = KeyPair::generate(&mut csprng);
    let (sending_chain_root_key, sending_chain_chain_key) = root_key.create_chain(&their_signed_pre_key, &sending_ratchet_key.private_key)?;
    let self_session = local_identity == their_identity_key;
    let pqr_state = spqr::initial_state(spqr::Params {
        auth_key: &pqr_key, version: spqr::Version::V0, direction: spqr::Direction::A2B,
        min_version: spqr::Version::V0, chain_params: spqr_chain_params(self_session),
    }).map_err(|e| SignalProtocolError::InvalidArgument(format!("pqr x3dh: {e}")))?;
    // KC-COMPAT: Use PRE_KYBER_VERSION (3) for X3DH sessions, matching v1 peers.
    let session = SessionState::new(CIPHERTEXT_MESSAGE_PRE_KYBER_VERSION, local_identity, their_identity_key, &sending_chain_root_key, &our_base_key_pair.public_key, pqr_state)
        .with_receiver_chain(&their_signed_pre_key, &chain_key)
        .with_sender_chain(&sending_ratchet_key, &sending_chain_chain_key);
    Ok(session)
}

pub(crate) fn initialize_bob_session(
    parameters: &BobSignalProtocolParameters,
) -> Result<SessionState> {
    // validate their base key
    if !parameters.their_base_key().is_canonical() {
        return Err(SignalProtocolError::InvalidMessage(
            crate::CiphertextMessageType::PreKey,
            "incoming base key is invalid",
        ));
    }

    let local_identity = parameters.our_identity_key_pair().identity_key();

    let mut secrets = Vec::with_capacity(32 * 6);

    secrets.extend_from_slice(&[0xFFu8; 32]); // "discontinuity bytes"

    secrets.extend_from_slice(
        &parameters
            .our_signed_pre_key_pair()
            .private_key
            .calculate_agreement(parameters.their_identity_key().public_key())?,
    );

    secrets.extend_from_slice(
        &parameters
            .our_identity_key_pair()
            .private_key()
            .calculate_agreement(parameters.their_base_key())?,
    );

    secrets.extend_from_slice(
        &parameters
            .our_signed_pre_key_pair()
            .private_key
            .calculate_agreement(parameters.their_base_key())?,
    );

    if let Some(our_one_time_pre_key_pair) = parameters.our_one_time_pre_key_pair() {
        secrets.extend_from_slice(
            &our_one_time_pre_key_pair
                .private_key
                .calculate_agreement(parameters.their_base_key())?,
        );
    }

    // KC-COMPAT: Only include Kyber KEM shared secret for PQXDH sessions.
    // X3DH sessions (from v1 peers) have no Kyber fields.
    let is_x3dh = parameters.our_kyber_pre_key_pair().is_none();
    if let (Some(kyber_kp), Some(kyber_ct)) = (parameters.our_kyber_pre_key_pair(), parameters.their_kyber_ciphertext()) {
        secrets.extend_from_slice(
            &kyber_kp.secret_key.decapsulate(kyber_ct)?,
        );
    }

    // KC-COMPAT: X3DH sessions use the old "WhisperText" HKDF label (64-byte output).
    // PQXDH sessions use "WhisperText_X25519_SHA-256_CRYSTALS-KYBER-1024" (96-byte output).
    let (root_key, chain_key, pqr_key) = if is_x3dh {
        let (rk, ck) = derive_keys_x3dh(&secrets);
        (rk, ck, [0u8; 32])
    } else {
        derive_keys(&secrets)
    };

    let self_session = local_identity == parameters.their_identity_key();
    let pqr_version = if is_x3dh { spqr::Version::V0 } else { spqr::Version::V1 };
    let pqr_state = spqr::initial_state(spqr::Params {
        auth_key: &pqr_key,
        version: pqr_version,
        direction: spqr::Direction::B2A,
        // Set min_version to V0 (allow fallback to no PQR at all) while
        // there are clients that don't speak PQR.  Once all clients speak
        // PQR, we can up this to V1 to require that all subsequent sessions
        // use at least V1.
        min_version: spqr::Version::V0,
        chain_params: spqr_chain_params(self_session),
    })
    .map_err(|e| {
        // Since this is an error associated with the initial creation of the state,
        // it must be a problem with the arguments provided.
        SignalProtocolError::InvalidArgument(format!(
            "post-quantum ratchet: error creating initial B2A state: {e}"
        ))
    })?;
    // KC-COMPAT: X3DH sessions must use version 3 so that the session_cipher
    // version check passes when decrypting version-3 messages from v1 peers.
    let session_version = if is_x3dh {
        CIPHERTEXT_MESSAGE_PRE_KYBER_VERSION
    } else {
        CIPHERTEXT_MESSAGE_CURRENT_VERSION
    };
    let session = SessionState::new(
        session_version,
        local_identity,
        parameters.their_identity_key(),
        &root_key,
        parameters.their_base_key(),
        pqr_state,
    )
    .with_sender_chain(parameters.our_ratchet_key_pair(), &chain_key);

    Ok(session)
}

pub fn initialize_alice_session_record<R: Rng + CryptoRng>(
    parameters: &AliceSignalProtocolParameters,
    csprng: &mut R,
) -> Result<SessionRecord> {
    Ok(SessionRecord::new(initialize_alice_session(
        parameters, csprng,
    )?))
}

pub fn initialize_bob_session_record(
    parameters: &BobSignalProtocolParameters,
) -> Result<SessionRecord> {
    Ok(SessionRecord::new(initialize_bob_session(parameters)?))
}
