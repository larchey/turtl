//! turtl's RFC 10024 hybrids as rustls key exchange groups, so that a real
//! TLS 1.3 handshake can test them against an independent implementation.
//! Everything else in the handshake (signatures, the key schedule, AEAD) is
//! rustls with its `ring` provider.

use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved};
use turtl::hybrid::{self, Ciphertext, Group, KeyPair, PublicKey};

/// One hybrid group, backed by turtl.
#[derive(Debug)]
pub struct TurtlGroup(pub Group);

pub static X25519MLKEM768: TurtlGroup = TurtlGroup(Group::X25519MlKem768);
pub static SECP256R1MLKEM768: TurtlGroup = TurtlGroup(Group::SecP256r1MlKem768);
pub static SECP384R1MLKEM1024: TurtlGroup = TurtlGroup(Group::SecP384r1MlKem1024);

/// The client's half: a key pair, waiting for the server's share.
struct Active {
    group: Group,
    keys: KeyPair,
    share: Vec<u8>,
}

/// TLS answers every refused share with illegal_parameter.
fn illegal(_: turtl::Error) -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

impl SupportedKxGroup for TurtlGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let keys = KeyPair::generate(self.0).map_err(|_| Error::FailedToGetRandomBytes)?;
        let share = keys.public_key().as_bytes().to_vec();
        Ok(Box::new(Active {
            group: self.0,
            keys,
            share,
        }))
    }

    /// The server's half: encapsulate to the client's share.
    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let public = PublicKey::new(client_share.to_vec(), self.0).map_err(illegal)?;
        let (ciphertext, secret) = hybrid::encapsulate(&public).map_err(illegal)?;
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: ciphertext.as_bytes().to_vec(),
            secret: SharedSecret::from(secret.as_bytes()),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::from(self.0.code_point())
    }
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        let ciphertext = Ciphertext::new(server_share.to_vec(), self.group).map_err(illegal)?;
        let secret = hybrid::decapsulate(&self.keys.private_key(), &ciphertext).map_err(illegal)?;
        Ok(SharedSecret::from(secret.as_bytes()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::from(self.group.code_point())
    }
}
