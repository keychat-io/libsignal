//
// Copyright 2020 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

use std::fmt;

use libsignal_core::derive_arrays;

use crate::proto::storage::session_structure;
use crate::{PrivateKey, PublicKey, Result, crypto};

#[derive(Clone)]
pub(crate) enum MessageKeyGenerator {
    Keys(MessageKeys),
    Seed((Vec<u8>, u32)),
}

impl fmt::Debug for MessageKeyGenerator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Keys(k) => f.debug_tuple("Keys").field(&k.counter()).finish(),
            Self::Seed((_, idx)) => f.debug_tuple("Seed").field(idx).finish(),
        }
    }
}

impl MessageKeyGenerator {
    pub(crate) fn new_from_seed(seed: &[u8], counter: u32) -> Self {
        Self::Seed((seed.to_vec(), counter))
    }
    pub(crate) fn generate_keys(self, pqr_key: spqr::MessageKey) -> MessageKeys {
        match self {
            Self::Seed((seed, counter)) => {
                MessageKeys::derive_keys(&seed, pqr_key.as_deref(), counter)
            }
            Self::Keys(k) => {
                // PQR keys should only be set for newer sessions, and in
                // newer sessions there should be only seed-based generators.
                assert!(pqr_key.is_none());
                k
            }
        }
    }
    pub(crate) fn into_pb(self) -> session_structure::chain::MessageKey {
        match self {
            Self::Keys(k) => session_structure::chain::MessageKey {
                cipher_key: k.cipher_key().to_vec(),
                mac_key: k.mac_key().to_vec(),
                iv: k.iv().to_vec(),
                index: k.counter(),
                seed: vec![],
            },
            Self::Seed((seed, counter)) => session_structure::chain::MessageKey {
                cipher_key: vec![],
                mac_key: vec![],
                iv: vec![],
                index: counter,
                seed,
            },
        }
    }
    pub(crate) fn from_pb(
        pb: session_structure::chain::MessageKey,
    ) -> std::result::Result<Self, &'static str> {
        Ok(if pb.seed.is_empty() {
            Self::Keys(MessageKeys {
                cipher_key: pb
                    .cipher_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| "invalid message cipher key")?,
                mac_key: pb
                    .mac_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| "invalid message MAC key")?,
                iv: pb
                    .iv
                    .as_slice()
                    .try_into()
                    .map_err(|_| "invalid message IV")?,
                counter: pb.index,
            })
        } else {
            Self::Seed((pb.seed, pb.index))
        })
    }
}

#[derive(Clone, Copy)]
pub(crate) struct MessageKeys {
    cipher_key: [u8; 32],
    mac_key: [u8; 32],
    iv: [u8; 16],
    counter: u32,
}

impl MessageKeys {
    pub(crate) fn derive_keys(
        input_key_material: &[u8],
        optional_salt: Option<&[u8]>,
        counter: u32,
    ) -> Self {
        let _trace = libsignal_debug::trace_block!("MessageKeys::derive_keys");
        let (cipher_key, mac_key, iv) = derive_arrays(|okm| {
            hkdf::Hkdf::<sha2::Sha256>::new(optional_salt, input_key_material)
                .expand(b"WhisperMessageKeys", okm)
                .expect("valid output length")
        });

        MessageKeys {
            cipher_key,
            mac_key,
            iv,
            counter,
        }
    }

    #[inline]
    pub(crate) fn cipher_key(&self) -> &[u8; 32] {
        &self.cipher_key
    }

    #[inline]
    pub(crate) fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    #[inline]
    pub(crate) fn iv(&self) -> &[u8; 16] {
        &self.iv
    }

    #[inline]
    pub(crate) fn counter(&self) -> u32 {
        self.counter
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ChainKey {
    key: [u8; 32],
    index: u32,
}

impl ChainKey {
    const MESSAGE_KEY_SEED: [u8; 1] = [0x01u8];
    const CHAIN_KEY_SEED: [u8; 1] = [0x02u8];

    pub(crate) fn new(key: [u8; 32], index: u32) -> Self {
        Self { key, index }
    }

    #[inline]
    pub(crate) fn key(&self) -> &[u8; 32] {
        &self.key
    }

    #[inline]
    pub(crate) fn index(&self) -> u32 {
        self.index
    }

    pub(crate) fn next_chain_key(&self) -> Self {
        Self {
            key: self.calculate_base_material(Self::CHAIN_KEY_SEED),
            index: self.index + 1,
        }
    }

    pub(crate) fn message_keys(&self) -> MessageKeyGenerator {
        MessageKeyGenerator::new_from_seed(
            &self.calculate_base_material(Self::MESSAGE_KEY_SEED),
            self.index,
        )
    }

    fn calculate_base_material(&self, seed: [u8; 1]) -> [u8; 32] {
        let _trace = libsignal_debug::trace_block!("keys::calculate_base_material");
        crypto::hmac_sha256(&self.key, &seed)
    }
}

/// KC-ADDR-V2: HKDF label of Keychat's receive-address seed.
pub(crate) const KEYCHAT_ADDRESS_V2_LABEL: &[u8] = b"keychat/addr/v2";

#[derive(Clone, Debug)]
pub(crate) struct RootKey {
    key: [u8; 32],
}

impl RootKey {
    pub(crate) fn new(key: [u8; 32]) -> Self {
        Self { key }
    }

    pub(crate) fn key(&self) -> &[u8; 32] {
        &self.key
    }

    #[cfg(any(test, feature = "keychat-legacy-x3dh"))]
    pub(crate) fn create_chain(
        self,
        their_ratchet_key: &PublicKey,
        our_ratchet_key: &PrivateKey,
    ) -> Result<(RootKey, ChainKey)> {
        let (root_key, chain_key, _) =
            self.create_chain_with_address_seed(their_ratchet_key, our_ratchet_key)?;
        Ok((root_key, chain_key))
    }

    /// KC-ADDR-V2: one DH ratchet step, plus Keychat's receive-address seed
    /// for the new chain. The seed uses the same HKDF inputs as the root-key
    /// update (salt = this root key, ikm = DH) with its own label, so both
    /// sides get it at the same step. PQXDH root keys carry the Kyber secret,
    /// so a quantum attacker who recovers the DH cannot recompute the seed.
    /// Only the seed leaves libsignal; the root key stays inside.
    pub(crate) fn create_chain_with_address_seed(
        self,
        their_ratchet_key: &PublicKey,
        our_ratchet_key: &PrivateKey,
    ) -> Result<(RootKey, ChainKey, [u8; 32])> {
        let shared_secret = our_ratchet_key.calculate_agreement(their_ratchet_key)?;
        let hkdf = hkdf::Hkdf::<sha2::Sha256>::new(Some(&self.key), &shared_secret);
        let (root_key, chain_key, []) = derive_arrays(|bytes| {
            hkdf.expand(b"WhisperRatchet", bytes)
                .expect("valid output length")
        });
        let mut address_seed = [0u8; 32];
        hkdf.expand(KEYCHAT_ADDRESS_V2_LABEL, &mut address_seed)
            .expect("valid output length");

        Ok((
            RootKey { key: root_key },
            ChainKey {
                key: chain_key,
                index: 0,
            },
            address_seed,
        ))
    }
}

impl fmt::Display for RootKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", hex::encode(self.key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // KC-ADDR-V2
    #[test]
    fn address_seed_shares_inputs_with_the_root_key_update() -> Result<()> {
        let mut rng = rand::rng();
        let ours = crate::KeyPair::generate(&mut rng);
        let theirs = crate::KeyPair::generate(&mut rng);
        let root = RootKey::new([7u8; 32]);

        let (plain_root, plain_chain) = root
            .clone()
            .create_chain(&theirs.public_key, &ours.private_key)?;
        let (root_a, chain_a, seed_a) = root
            .clone()
            .create_chain_with_address_seed(&theirs.public_key, &ours.private_key)?;
        // The other side of the same DH step gets the same seed.
        let (root_b, chain_b, seed_b) = root
            .clone()
            .create_chain_with_address_seed(&ours.public_key, &theirs.private_key)?;

        // The ratchet itself is unchanged.
        assert_eq!(plain_root.key(), root_a.key());
        assert_eq!(plain_chain.key(), chain_a.key());
        assert_eq!(root_a.key(), root_b.key());
        assert_eq!(chain_a.key(), chain_b.key());
        assert_eq!(seed_a, seed_b);

        // HKDF(salt = root key, ikm = DH, info = "keychat/addr/v2").
        let dh = ours.private_key.calculate_agreement(&theirs.public_key)?;
        let mut expected = [0u8; 32];
        hkdf::Hkdf::<sha2::Sha256>::new(Some(&[7u8; 32]), &dh)
            .expand(b"keychat/addr/v2", &mut expected)
            .expect("valid output length");
        assert_eq!(seed_a, expected);

        // Separated from the root and chain keys, and bound to the root key.
        assert_ne!(&seed_a, root_a.key());
        assert_ne!(&seed_a, chain_a.key());
        let (_, _, other_root_seed) = RootKey::new([8u8; 32])
            .create_chain_with_address_seed(&theirs.public_key, &ours.private_key)?;
        assert_ne!(seed_a, other_root_seed);
        Ok(())
    }

    #[test]
    fn address_seed_root_and_chain_known_answer() -> Result<()> {
        // The RFC 7748 section 6.1 X25519 test key pair and shared secret.
        // The expected root and chain bytes are independently calculated with
        // the original WhisperRatchet HKDF inputs and output split.
        let private = PrivateKey::deserialize(
            &hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .expect("hex"),
        )?;
        let public = PublicKey::deserialize(
            &hex::decode("05de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
                .expect("hex"),
        )?;
        let (root, chain, seed) =
            RootKey::new([7; 32]).create_chain_with_address_seed(&public, &private)?;
        assert_eq!(
            hex::encode(root.key()),
            "664d836e8fea11db7f6fc7b4ad7abcc549dd15e96f26450923925ec49525c57d"
        );
        assert_eq!(
            hex::encode(chain.key()),
            "00c119922ce865eb2c337da9c33f814bc38a23d079d1645572c5028b847fc149"
        );
        assert_eq!(
            hex::encode(seed),
            "4f3d553f82212ec7f977e75dd2b8d1cb5af382f6bb9c285e6cebde6eae19db56"
        );
        Ok(())
    }

    #[test]
    fn test_chain_key_derivation() -> Result<()> {
        let seed = [
            0x8au8, 0xb7, 0x2d, 0x6f, 0x4c, 0xc5, 0xac, 0x0d, 0x38, 0x7e, 0xaf, 0x46, 0x33, 0x78,
            0xdd, 0xb2, 0x8e, 0xdd, 0x07, 0x38, 0x5b, 0x1c, 0xb0, 0x12, 0x50, 0xc7, 0x15, 0x98,
            0x2e, 0x7a, 0xd4, 0x8f,
        ];
        let message_key = [
            0xbfu8, 0x51, 0xe9, 0xd7, 0x5e, 0x0e, 0x31, 0x03, 0x10, 0x51, 0xf8, 0x2a, 0x24, 0x91,
            0xff, 0xc0, 0x84, 0xfa, 0x29, 0x8b, 0x77, 0x93, 0xbd, 0x9d, 0xb6, 0x20, 0x05, 0x6f,
            0xeb, 0xf4, 0x52, 0x17,
        ];
        let mac_key = [
            0xc6u8, 0xc7, 0x7d, 0x6a, 0x73, 0xa3, 0x54, 0x33, 0x7a, 0x56, 0x43, 0x5e, 0x34, 0x60,
            0x7d, 0xfe, 0x48, 0xe3, 0xac, 0xe1, 0x4e, 0x77, 0x31, 0x4d, 0xc6, 0xab, 0xc1, 0x72,
            0xe7, 0xa7, 0x03, 0x0b,
        ];
        let next_chain_key = [
            0x28u8, 0xe8, 0xf8, 0xfe, 0xe5, 0x4b, 0x80, 0x1e, 0xef, 0x7c, 0x5c, 0xfb, 0x2f, 0x17,
            0xf3, 0x2c, 0x7b, 0x33, 0x44, 0x85, 0xbb, 0xb7, 0x0f, 0xac, 0x6e, 0xc1, 0x03, 0x42,
            0xa2, 0x46, 0xd1, 0x5d,
        ];

        let chain_key = ChainKey::new(seed, 0);
        assert_eq!(&seed, chain_key.key());
        assert_eq!(
            &message_key,
            chain_key.message_keys().generate_keys(None).cipher_key()
        );
        assert_eq!(
            &mac_key,
            chain_key.message_keys().generate_keys(None).mac_key()
        );
        assert_eq!(&next_chain_key, chain_key.next_chain_key().key());
        assert_eq!(0, chain_key.index());
        assert_eq!(0, chain_key.message_keys().generate_keys(None).counter());
        assert_eq!(1, chain_key.next_chain_key().index());
        assert_eq!(
            1,
            chain_key
                .next_chain_key()
                .message_keys()
                .generate_keys(None)
                .counter()
        );
        Ok(())
    }
}
