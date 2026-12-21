//! Key derivation from an ML-KEM shared secret.
//!
//! [`Shell::derive_key`] is the KMAC256 key derivation function of NIST
//! SP 800-108r1 (§4.4), with the shared secret as the key-derivation key.

use super::SharedSecret;
use crate::common::hash::kmac256;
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
}

#[cfg(test)]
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
}
