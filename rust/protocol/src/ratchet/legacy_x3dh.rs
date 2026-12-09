// SPDX-License-Identifier: AGPL-3.0-only

//! Keychat 1.x interoperability. This is an explicit opt-in to the existing
//! version-3 X3DH format, not a fallback from a failed PQXDH handshake.

use libsignal_core::derive_arrays;
use rand::{CryptoRng, Rng};

use super::{ChainKey, RootKey, spqr_chain_params};
use crate::protocol::CIPHERTEXT_MESSAGE_PRE_KYBER_VERSION;
use crate::state::SessionState;
use crate::{
    CiphertextMessageType, IdentityKey, IdentityKeyPair, KeyPair, PublicKey, Result,
    SignalProtocolError,
};

fn derive_keys(secret_input: &[u8]) -> (RootKey, ChainKey) {
    let (root, chain, []) = derive_arrays(|bytes| {
        hkdf::Hkdf::<sha2::Sha256>::new(None, secret_input)
            .expand(b"WhisperText", bytes)
            .expect("valid output length")
    });
    (RootKey::new(root), ChainKey::new(chain, 0))
}

fn legacy_pqr_state(
    direction: spqr::Direction,
    self_session: bool,
) -> Result<spqr::SerializedState> {
    // Version 3 used the disabled SPQR state. This is never used for PQXDH.
    spqr::initial_state(spqr::Params {
        auth_key: &[0; 32],
        version: spqr::Version::V0,
        direction,
        min_version: spqr::Version::V0,
        chain_params: spqr_chain_params(self_session),
    })
    .map_err(|e| SignalProtocolError::InvalidArgument(format!("legacy X3DH PQR state: {e}")))
}

pub(crate) fn initialize_initiator<R: Rng + CryptoRng>(
    our_identity: &IdentityKeyPair,
    our_ephemeral: &KeyPair,
    their_identity: &IdentityKey,
    their_signed: PublicKey,
    their_one_time: Option<PublicKey>,
    self_session: bool,
    csprng: &mut R,
) -> Result<SessionState> {
    let mut secrets = Vec::with_capacity(32 * 5);
    secrets.extend_from_slice(&[0xff; 32]);
    secrets.extend_from_slice(
        &our_identity
            .private_key()
            .calculate_agreement(&their_signed)?,
    );
    secrets.extend_from_slice(
        &our_ephemeral
            .private_key
            .calculate_agreement(their_identity.public_key())?,
    );
    secrets.extend_from_slice(
        &our_ephemeral
            .private_key
            .calculate_agreement(&their_signed)?,
    );
    if let Some(key) = their_one_time {
        secrets.extend_from_slice(&our_ephemeral.private_key.calculate_agreement(&key)?);
    }
    let (root, chain) = derive_keys(&secrets);
    let sender = KeyPair::generate(csprng);
    let (sending_root, sending_chain) = root.create_chain(&their_signed, &sender.private_key)?;
    Ok(SessionState::new(
        CIPHERTEXT_MESSAGE_PRE_KYBER_VERSION,
        our_identity.identity_key(),
        their_identity,
        &sending_root,
        &our_ephemeral.public_key,
        legacy_pqr_state(spqr::Direction::A2B, self_session)?,
    )
    .with_receiver_chain(&their_signed, &chain)
    .with_sender_chain(&sender, &sending_chain))
}

pub(crate) fn initialize_recipient(
    our_identity: &IdentityKeyPair,
    our_signed: &KeyPair,
    our_one_time: Option<KeyPair>,
    their_identity: &IdentityKey,
    their_ephemeral: &PublicKey,
    self_session: bool,
) -> Result<SessionState> {
    if !their_ephemeral.is_canonical() {
        return Err(SignalProtocolError::InvalidMessage(
            CiphertextMessageType::PreKey,
            "incoming base key is invalid".to_owned(),
        ));
    }
    let mut secrets = Vec::with_capacity(32 * 5);
    secrets.extend_from_slice(&[0xff; 32]);
    secrets.extend_from_slice(
        &our_signed
            .private_key
            .calculate_agreement(their_identity.public_key())?,
    );
    secrets.extend_from_slice(
        &our_identity
            .private_key()
            .calculate_agreement(their_ephemeral)?,
    );
    secrets.extend_from_slice(
        &our_signed
            .private_key
            .calculate_agreement(their_ephemeral)?,
    );
    if let Some(key) = our_one_time {
        secrets.extend_from_slice(&key.private_key.calculate_agreement(their_ephemeral)?);
    }
    let (root, chain) = derive_keys(&secrets);
    Ok(SessionState::new(
        CIPHERTEXT_MESSAGE_PRE_KYBER_VERSION,
        our_identity.identity_key(),
        their_identity,
        &root,
        their_ephemeral,
        legacy_pqr_state(spqr::Direction::B2A, self_session)?,
    )
    .with_sender_chain(our_signed, &chain))
}
