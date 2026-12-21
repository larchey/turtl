//! SLH-DSA parameter sets (FIPS 205 Table 2).

/// SLH-DSA parameter set.
///
/// The `s` sets have small signatures and slow signing, the `f` sets the
/// reverse. Verification is fast with all of them. The SHAKE and SHA-2 sets of
/// a category have the same sizes and security; they differ only in the hash
/// function (FIPS 205 Section 11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParameterSet {
    /// SLH-DSA-SHAKE-128s (security category 1)
    SlhDsaShake128s,
    /// SLH-DSA-SHAKE-128f (security category 1)
    SlhDsaShake128f,
    /// SLH-DSA-SHAKE-192s (security category 3)
    SlhDsaShake192s,
    /// SLH-DSA-SHAKE-192f (security category 3)
    SlhDsaShake192f,
    /// SLH-DSA-SHAKE-256s (security category 5)
    SlhDsaShake256s,
    /// SLH-DSA-SHAKE-256f (security category 5)
    SlhDsaShake256f,
    /// SLH-DSA-SHA2-128s (security category 1)
    SlhDsaSha2_128s,
    /// SLH-DSA-SHA2-128f (security category 1)
    SlhDsaSha2_128f,
    /// SLH-DSA-SHA2-192s (security category 3)
    SlhDsaSha2_192s,
    /// SLH-DSA-SHA2-192f (security category 3)
    SlhDsaSha2_192f,
    /// SLH-DSA-SHA2-256s (security category 5)
    SlhDsaSha2_256s,
    /// SLH-DSA-SHA2-256f (security category 5)
    SlhDsaSha2_256f,
}

/// The numbers of FIPS 205 Table 2. `lg_w` is 4 in every set.
#[derive(Clone, Copy)]
pub(crate) struct Params {
    /// Length in bytes of a hash value, and of each part of a key.
    pub n: usize,
    /// Number of layers of the hypertree.
    pub d: usize,
    /// Height of each tree of the hypertree (h' in FIPS 205).
    pub hp: usize,
    /// Height of each FORS tree.
    pub a: usize,
    /// Number of FORS trees.
    pub k: usize,
    /// SHA-2 instead of SHAKE (FIPS 205 Section 11.2).
    pub sha2: bool,
}

impl Params {
    /// Number of chains in a WOTS+ key: 2n for the message, 3 for the checksum.
    pub const fn wots_len(&self) -> usize {
        2 * self.n + 3
    }

    /// Bytes of a signature's FORS part.
    pub const fn fors_bytes(&self) -> usize {
        self.k * (1 + self.a) * self.n
    }

    /// Bytes of one layer of a signature's hypertree part.
    pub const fn xmss_bytes(&self) -> usize {
        (self.wots_len() + self.hp) * self.n
    }
}

impl ParameterSet {
    pub(crate) const fn params(&self) -> Params {
        let (n, d, hp, a, k) = match self {
            Self::SlhDsaShake128s | Self::SlhDsaSha2_128s => (16, 7, 9, 12, 14),
            Self::SlhDsaShake128f | Self::SlhDsaSha2_128f => (16, 22, 3, 6, 33),
            Self::SlhDsaShake192s | Self::SlhDsaSha2_192s => (24, 7, 9, 14, 17),
            Self::SlhDsaShake192f | Self::SlhDsaSha2_192f => (24, 22, 3, 8, 33),
            Self::SlhDsaShake256s | Self::SlhDsaSha2_256s => (32, 8, 8, 14, 22),
            Self::SlhDsaShake256f | Self::SlhDsaSha2_256f => (32, 17, 4, 9, 35),
        };
        let sha2 = matches!(
            self,
            Self::SlhDsaSha2_128s
                | Self::SlhDsaSha2_128f
                | Self::SlhDsaSha2_192s
                | Self::SlhDsaSha2_192f
                | Self::SlhDsaSha2_256s
                | Self::SlhDsaSha2_256f
        );
        Params {
            n,
            d,
            hp,
            a,
            k,
            sha2,
        }
    }

    /// Size in bytes of each seed, and of every hash value (n in FIPS 205).
    pub const fn seed_size(&self) -> usize {
        self.params().n
    }

    /// Security strength in bits, 8n: the collision strength a pre-hash
    /// needs (FIPS 205 Section 10.2.2).
    pub const fn lambda(&self) -> usize {
        8 * self.params().n
    }

    /// Public key size in bytes
    pub const fn public_key_size(&self) -> usize {
        2 * self.params().n
    }

    /// Private key size in bytes
    pub const fn private_key_size(&self) -> usize {
        4 * self.params().n
    }

    /// Signature size in bytes
    pub const fn signature_size(&self) -> usize {
        let p = self.params();
        p.n + p.fors_bytes() + p.d * p.xmss_bytes()
    }

    /// NIST security category
    pub const fn security_category(&self) -> usize {
        match self.params().n {
            16 => 1,
            24 => 3,
            _ => 5,
        }
    }
}
