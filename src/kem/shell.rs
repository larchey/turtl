//! Key derivation from an ML-KEM shared secret.
//!
//! [`Shell::derive_key`] is the KMAC256 key derivation function of NIST
//! SP 800-108r1 (§4.4), with the shared secret as the key-derivation key. The
//! older fixed-purpose methods are deprecated: they use an ad hoc
//! SHAKE256(label || shared secret) construction and return keys that are not
//! wiped.

use super::SharedSecret;
use crate::common::hash::{kmac256, shake256};
use crate::error::{Error, Result};
use alloc::{string::ToString, vec::Vec};
use zeroize::Zeroizing;

/// ML-KEM Shell for key derivation and usage
#[derive(Clone, Debug)]
pub struct Shell {
    /// The underlying shared secret
    shared_secret: SharedSecret,
}

impl Shell {
    /// Create a new Shell from a shared secret
    pub fn new(shared_secret: SharedSecret) -> Self {
        Self { shared_secret }
    }

    /// Get the raw shared secret
    pub fn shared_secret(&self) -> &SharedSecret {
        &self.shared_secret
    }

    /// Derives an `N`-byte key with the KMAC-based key derivation function of
    /// NIST SP 800-108r1, §4.4:
    ///
    /// K_OUT = KMAC256(K = shared secret, X = `context`, L = 8N, S = `label`)
    ///
    /// `label` names what the key is for (say `b"MyApp v1 AES-256-GCM key"`);
    /// `context` binds it to the session, such as a transcript hash or the
    /// parties' identities. Keys with a different label, context or length
    /// are independent. Either may be empty, but a label unique to the
    /// protocol is what keeps its keys apart from any other use of the
    /// same secret.
    ///
    /// The key is wiped when dropped.
    ///
    /// ```
    /// # use turtl::kem::{shell::Shell, SharedSecret};
    /// # let shell = Shell::new(SharedSecret::new([7; 32]));
    /// let key = shell.derive_key::<32>(b"MyApp v1 AES-256-GCM key", b"session 42");
    /// assert_eq!(key.len(), 32);
    /// ```
    pub fn derive_key<const N: usize>(&self, label: &[u8], context: &[u8]) -> Zeroizing<[u8; N]> {
        const { assert!(N > 0, "SP 800-108r1 derives at least one byte") };
        let mut key = Zeroizing::new([0u8; N]);
        kmac256(self.shared_secret.as_bytes(), context, label, key.as_mut());
        key
    }

    /// Derive an encryption key for AES-256
    #[deprecated(
        since = "2.0.0",
        note = "ad hoc SHAKE256 construction, and the key is not wiped: use `derive_key`, the KMAC256 KDF of NIST SP 800-108r1"
    )]
    pub fn derive_encryption_key(&self) -> [u8; 32] {
        let mut key = [0u8; 32];
        self.derive(ENC_LABEL, &mut key);
        key
    }

    /// Derive an authentication key for HMAC
    #[deprecated(
        since = "2.0.0",
        note = "ad hoc SHAKE256 construction, and the key is not wiped: use `derive_key`, the KMAC256 KDF of NIST SP 800-108r1"
    )]
    pub fn derive_authentication_key(&self) -> [u8; 32] {
        let mut key = [0u8; 32];
        self.derive(AUTH_LABEL, &mut key);
        key
    }

    /// Derive multiple keys at once
    #[deprecated(
        since = "2.0.0",
        note = "ad hoc SHAKE256 construction, and the keys are not wiped: use `derive_key` for each key, the KMAC256 KDF of NIST SP 800-108r1"
    )]
    pub fn derive_key_pair(&self) -> ([u8; 32], [u8; 32]) {
        let mut out = Zeroizing::new([0u8; 64]);
        self.derive(PAIR_LABEL, out.as_mut());

        let mut key1 = [0u8; 32];
        let mut key2 = [0u8; 32];
        key1.copy_from_slice(&out[0..32]);
        key2.copy_from_slice(&out[32..64]);
        (key1, key2)
    }

    /// Derive a key for a caller-chosen purpose (at most 64 bytes of context).
    ///
    /// The labels used by the fixed-purpose methods above (`b"enc-key\0"`,
    /// `b"auth-key\0"`, `b"key-pair\0"`) are reserved and rejected, so a
    /// caller context can never reproduce one of those keys.
    #[deprecated(
        since = "2.0.0",
        note = "ad hoc SHAKE256 construction, and the key is not wiped: use `derive_key`, the KMAC256 KDF of NIST SP 800-108r1"
    )]
    pub fn derive_key_for_context(&self, context: &[u8]) -> Result<[u8; 32]> {
        if context.len() > 64 {
            return Err(Error::EncodingError("Context too long".to_string()));
        }
        if RESERVED_LABELS.contains(&context) {
            return Err(Error::EncodingError(
                "Context is reserved for a built-in key".to_string(),
            ));
        }

        let mut key = [0u8; 32];
        self.derive(context, &mut key);
        Ok(key)
    }

    /// SHAKE256(label || shared_secret).
    ///
    /// The shared secret is always 32 bytes, so the label is recoverable from
    /// the input: distinct labels never share an input.
    fn derive(&self, label: &[u8], out: &mut [u8]) {
        let mut input = Zeroizing::new(Vec::with_capacity(label.len() + 32));
        input.extend_from_slice(label);
        input.extend_from_slice(self.shared_secret.as_bytes());

        let derived = Zeroizing::new(shake256(&input, out.len()));
        out.copy_from_slice(&derived);
    }
}

const ENC_LABEL: &[u8] = b"enc-key\0";
const AUTH_LABEL: &[u8] = b"auth-key\0";
const PAIR_LABEL: &[u8] = b"key-pair\0";
const RESERVED_LABELS: [&[u8]; 3] = [ENC_LABEL, AUTH_LABEL, PAIR_LABEL];

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;

    /// `derive_key` is KMAC256 with the secret as key, the context as data and
    /// the label as customization string, in that order.
    #[test]
    fn derive_key_is_sp800_108_kmac() {
        let ss = [9u8; 32];
        let shell = Shell::new(SharedSecret::new(ss));
        let key = shell.derive_key::<48>(b"label", b"context");
        let mut expected = [0u8; 48];
        kmac256(&ss, b"context", b"label", &mut expected);
        assert_eq!(*key, expected);
        // Length is an input (L), not a truncation.
        assert_ne!(
            shell.derive_key::<32>(b"label", b"context")[..],
            expected[..32]
        );
        // Label and context are not interchangeable.
        assert_ne!(
            *shell.derive_key::<32>(b"context", b"label"),
            *shell.derive_key::<32>(b"label", b"context")
        );
        assert_ne!(
            *shell.derive_key::<32>(b"a", b""),
            *shell.derive_key::<32>(b"", b"a")
        );
    }

    #[test]
    fn test_key_derivation() {
        // Create a dummy shared secret
        let secret_bytes = [42u8; 32];
        let shared_secret = SharedSecret::new(secret_bytes);

        // Create a shell
        let shell = Shell::new(shared_secret);

        // Derive keys
        let enc_key = shell.derive_encryption_key();
        let auth_key = shell.derive_authentication_key();

        // Keys should be different
        assert_ne!(enc_key, auth_key);

        // Keys should be deterministic
        let enc_key2 = shell.derive_encryption_key();
        assert_eq!(enc_key, enc_key2);
    }

    #[test]
    fn test_key_pair_derivation() {
        // Create a dummy shared secret
        let secret_bytes = [42u8; 32];
        let shared_secret = SharedSecret::new(secret_bytes);

        // Create a shell
        let shell = Shell::new(shared_secret);

        // Derive key pair
        let (key1, key2) = shell.derive_key_pair();

        // Keys should be different
        assert_ne!(key1, key2);

        // Keys should be deterministic
        let (key1_again, key2_again) = shell.derive_key_pair();
        assert_eq!(key1, key1_again);
        assert_eq!(key2, key2_again);
    }

    #[test]
    fn test_contextual_key_derivation() {
        // Create a dummy shared secret
        let secret_bytes = [42u8; 32];
        let shared_secret = SharedSecret::new(secret_bytes);

        // Create a shell
        let shell = Shell::new(shared_secret);

        // Derive keys for different contexts
        let key1 = shell.derive_key_for_context(b"context1").unwrap();
        let key2 = shell.derive_key_for_context(b"context2").unwrap();

        // Keys for different contexts should be different
        assert_ne!(key1, key2);

        // Keys for the same context should be the same
        let key1_again = shell.derive_key_for_context(b"context1").unwrap();
        assert_eq!(key1, key1_again);
    }

    #[test]
    fn test_user_context_cannot_collide_with_builtin_keys() {
        let shell = Shell::new(SharedSecret::new([9u8; 32]));
        for label in [&b"enc-key\0"[..], b"auth-key\0", b"key-pair\0"] {
            assert!(shell.derive_key_for_context(label).is_err());
        }
        for label in [&b"enc-key"[..], b"auth-key", b"key-pair", b"enc-key\0\0"] {
            let k = shell.derive_key_for_context(label).unwrap();
            assert_ne!(k, shell.derive_encryption_key());
            assert_ne!(k, shell.derive_authentication_key());
            assert_ne!(k, shell.derive_key_pair().0);
        }
    }

    /// Outputs are unchanged from v1.0.0: SHAKE256(label || shared_secret).
    #[test]
    fn test_outputs_match_v1_0_0() {
        let ss = [9u8; 32];
        let shell = Shell::new(SharedSecret::new(ss));
        let v1 = |label: &[u8], n: usize| shake256(&[label, &ss[..]].concat(), n);
        assert_eq!(shell.derive_encryption_key().to_vec(), v1(b"enc-key\0", 32));
        assert_eq!(
            shell.derive_authentication_key().to_vec(),
            v1(b"auth-key\0", 32)
        );
        let (k1, k2) = shell.derive_key_pair();
        assert_eq!([k1, k2].concat(), v1(b"key-pair\0", 64));
        assert_eq!(
            shell.derive_key_for_context(b"app").unwrap().to_vec(),
            v1(b"app", 32)
        );
    }
}
