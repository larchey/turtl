//! LMS and HSS signature verification (RFC 8554, NIST SP 800-208).
//!
//! LMS (Leighton–Micali Signatures) and its multi-level form HSS are stateful
//! hash-based signatures. Their security rests only on the hash function.
//! CNSA 2.0 names them, with XMSS, for signing software and firmware.
//!
//! This module **verifies** them. It does not sign: an LMS private key may sign
//! each one-time key only once, so signing needs state that survives crashes,
//! restores and copies, which belongs in the signer (often an HSM), not here.
//!
//! All parameter sets of RFC 8554 and SP 800-208 are accepted: SHA-256,
//! SHA-256/192, SHAKE256/256 and SHAKE256/192, every tree height (5 to 25) and
//! every Winternitz width (1, 2, 4, 8). As SP 800-208 requires, the one-time
//! signatures of a tree use the same hash and output length as the tree.
//!
//! - [`PublicKey::new`] takes an HSS public key (RFC 8554 Section 6.1), which
//!   starts with the number of levels; its signatures are HSS signatures.
//! - [`PublicKey::from_lms`] takes a single LMS public key (Section 5.3); its
//!   signatures are LMS signatures. This is the format NIST's ACVP tests use.
//!
//! Verification handles only public data and is not constant-time.
//!
//! # Example
//!
//! ```no_run
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use turtl::lms::{verify, PublicKey};
//!
//! let public_key = PublicKey::new(std::fs::read("vendor-hss.pub")?)?;
//! let firmware = std::fs::read("firmware.bin")?;
//! let signature = std::fs::read("firmware.bin.sig")?;
//! if !verify(&public_key, &firmware, &signature) {
//!     return Err("firmware signature does not verify".into());
//! }
//! # Ok(())
//! # }
//! ```

use crate::common::hash::SHAKE256Context;
use crate::common::sha2::{Hash as _, Sha256};
use crate::error::{Error, Result};
use alloc::vec::Vec;

const D_PBLC: [u8; 2] = [0x80, 0x80];
const D_MESG: [u8; 2] = [0x81, 0x81];
const D_LEAF: [u8; 2] = [0x82, 0x82];
const D_INTR: [u8; 2] = [0x83, 0x83];

/// The most levels an HSS key may have (RFC 8554 Section 6).
const MAX_LEVELS: u32 = 8;

/// The four hash functions of RFC 8554 and SP 800-208.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HashFn {
    /// SHA-256, or SHA-256/192: its first 24 bytes.
    Sha256,
    /// SHAKE256 with 32 or 24 bytes of output.
    Shake256,
}

/// The LMS tree parameter sets: RFC 8554 Section 5.1 and SP 800-208 Section 4.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum LmsType {
    Sha256M32H5,
    Sha256M32H10,
    Sha256M32H15,
    Sha256M32H20,
    Sha256M32H25,
    Sha256M24H5,
    Sha256M24H10,
    Sha256M24H15,
    Sha256M24H20,
    Sha256M24H25,
    ShakeM32H5,
    ShakeM32H10,
    ShakeM32H15,
    ShakeM32H20,
    ShakeM32H25,
    ShakeM24H5,
    ShakeM24H10,
    ShakeM24H15,
    ShakeM24H20,
    ShakeM24H25,
}

const LMS_TYPES: [LmsType; 20] = {
    use LmsType::*;
    [
        Sha256M32H5,
        Sha256M32H10,
        Sha256M32H15,
        Sha256M32H20,
        Sha256M32H25,
        Sha256M24H5,
        Sha256M24H10,
        Sha256M24H15,
        Sha256M24H20,
        Sha256M24H25,
        ShakeM32H5,
        ShakeM32H10,
        ShakeM32H15,
        ShakeM32H20,
        ShakeM32H25,
        ShakeM24H5,
        ShakeM24H10,
        ShakeM24H15,
        ShakeM24H20,
        ShakeM24H25,
    ]
};

impl LmsType {
    /// The type code (`LMS_SHA256_M32_H5` is 5, `LMS_SHAKE_M24_H25` is 0x18).
    pub const fn code(self) -> u32 {
        self as u32 + 5
    }

    /// The parameter set with this type code.
    pub fn from_code(code: u32) -> Option<Self> {
        let index = code.checked_sub(5)?;
        LMS_TYPES.get(index as usize).copied()
    }

    /// The height of the tree: the key has 2^h one-time keys.
    pub const fn height(self) -> u32 {
        5 * (self as u32 % 5 + 1)
    }

    /// m, the bytes in each hash value.
    pub const fn hash_bytes(self) -> usize {
        if (self as u32 / 5).is_multiple_of(2) {
            32
        } else {
            24
        }
    }

    fn hash(self) -> HashFn {
        if (self as u32) < 10 {
            HashFn::Sha256
        } else {
            HashFn::Shake256
        }
    }
}

/// The LM-OTS one-time signature parameter sets: RFC 8554 Section 4.1 and
/// SP 800-208 Section 4.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum LmOtsType {
    Sha256N32W1,
    Sha256N32W2,
    Sha256N32W4,
    Sha256N32W8,
    Sha256N24W1,
    Sha256N24W2,
    Sha256N24W4,
    Sha256N24W8,
    ShakeN32W1,
    ShakeN32W2,
    ShakeN32W4,
    ShakeN32W8,
    ShakeN24W1,
    ShakeN24W2,
    ShakeN24W4,
    ShakeN24W8,
}

const OTS_TYPES: [LmOtsType; 16] = {
    use LmOtsType::*;
    [
        Sha256N32W1,
        Sha256N32W2,
        Sha256N32W4,
        Sha256N32W8,
        Sha256N24W1,
        Sha256N24W2,
        Sha256N24W4,
        Sha256N24W8,
        ShakeN32W1,
        ShakeN32W2,
        ShakeN32W4,
        ShakeN32W8,
        ShakeN24W1,
        ShakeN24W2,
        ShakeN24W4,
        ShakeN24W8,
    ]
};

impl LmOtsType {
    /// The type code (`LMOTS_SHA256_N32_W1` is 1, `LMOTS_SHAKE_N24_W8` is 0x10).
    pub const fn code(self) -> u32 {
        self as u32 + 1
    }

    /// The parameter set with this type code.
    pub fn from_code(code: u32) -> Option<Self> {
        let index = code.checked_sub(1)?;
        OTS_TYPES.get(index as usize).copied()
    }

    /// n, the bytes in each hash value.
    pub const fn hash_bytes(self) -> usize {
        if (self as u32 / 4).is_multiple_of(2) {
            32
        } else {
            24
        }
    }

    /// w, the Winternitz width in bits: 1, 2, 4 or 8.
    pub const fn width(self) -> u32 {
        1 << (self as u32 % 4)
    }

    fn hash(self) -> HashFn {
        if (self as u32) < 8 {
            HashFn::Sha256
        } else {
            HashFn::Shake256
        }
    }

    /// p, the number of hash chains, and ls, the checksum's left shift
    /// (RFC 8554 Appendix B; SP 800-208 Table 2 for n = 24).
    const fn chains(self) -> (usize, u32) {
        match (self.hash_bytes(), self.width()) {
            (32, 1) => (265, 7),
            (32, 2) => (133, 6),
            (32, 4) => (67, 4),
            (32, _) => (34, 0),
            (_, 1) => (200, 8),
            (_, 2) => (101, 6),
            (_, 4) => (51, 4),
            _ => (26, 0),
        }
    }

    /// Bytes in an LM-OTS signature: type, C and p chain values.
    const fn signature_bytes(self) -> usize {
        4 + self.hash_bytes() * (1 + self.chains().0)
    }
}

/// The hash of RFC 8554, truncated to `n` bytes.
enum Hasher {
    Sha256(Sha256),
    Shake256(SHAKE256Context),
}

impl Hasher {
    fn new(hash: HashFn) -> Self {
        match hash {
            HashFn::Sha256 => Hasher::Sha256(Sha256::new()),
            HashFn::Shake256 => Hasher::Shake256(SHAKE256Context::init()),
        }
    }

    fn update(&mut self, data: &[u8]) -> &mut Self {
        match self {
            Hasher::Sha256(h) => h.update(data),
            Hasher::Shake256(h) => h.absorb(data),
        }
        self
    }

    /// Write the first `out.len()` bytes of the output.
    fn finish(self, out: &mut [u8]) {
        match self {
            Hasher::Sha256(h) => h.finalize_into(out),
            Hasher::Shake256(mut h) => h.squeeze_into(out),
        }
    }
}

/// A reader over a signature or key that fails, rather than panics, past the end.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        if self.0.len() < len {
            return None;
        }
        let (head, rest) = self.0.split_at(len);
        self.0 = rest;
        Some(head)
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
}

/// One LMS public key: its types, identifier I and root T[1].
#[derive(Clone, Copy)]
struct LmsKey<'a> {
    lms: LmsType,
    ots: LmOtsType,
    id: &'a [u8],
    root: &'a [u8],
}

impl<'a> LmsKey<'a> {
    /// Read an LMS public key, refusing unknown types and one-time signatures
    /// whose hash differs from the tree's (SP 800-208 Section 4).
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        let lms = LmsType::from_code(r.u32()?)?;
        let ots = LmOtsType::from_code(r.u32()?)?;
        if lms.hash() != ots.hash() || lms.hash_bytes() != ots.hash_bytes() {
            return None;
        }
        let id = r.take(16)?;
        let root = r.take(lms.hash_bytes())?;
        Some(Self { lms, ots, id, root })
    }

    /// RFC 8554 Algorithm 6a: verify one LMS signature, read from `r`.
    fn verify(&self, message: &[u8], r: &mut Reader<'_>) -> bool {
        let Some(q) = r.u32() else { return false };
        let ots = r.u32().and_then(LmOtsType::from_code);
        if ots != Some(self.ots) {
            return false;
        }
        let Some(ots_sig) = r.take(self.ots.signature_bytes() - 4) else {
            return false;
        };
        if r.u32().and_then(LmsType::from_code) != Some(self.lms) {
            return false;
        }
        let (m, h) = (self.lms.hash_bytes(), self.lms.height());
        let Some(path) = r.take(m * h as usize) else {
            return false;
        };
        if q >= 1 << h {
            return false;
        }

        let mut node = [0u8; 32];
        let node = &mut node[..m];
        ots_candidate(self.ots, self.id, q, message, ots_sig, node);
        let hash = self.lms.hash();
        let mut number = (1u32 << h) + q;
        let mut leaf = Hasher::new(hash);
        leaf.update(self.id)
            .update(&number.to_be_bytes())
            .update(&D_LEAF);
        leaf.update(node);
        leaf.finish(node);
        for sibling in path.chunks_exact(m) {
            let mut parent = Hasher::new(hash);
            parent
                .update(self.id)
                .update(&(number / 2).to_be_bytes())
                .update(&D_INTR);
            if number % 2 == 1 {
                parent.update(sibling).update(node);
            } else {
                parent.update(node).update(sibling);
            }
            parent.finish(node);
            number /= 2;
        }
        node == self.root
    }
}

/// RFC 8554 Algorithm 4b: the LM-OTS public key a signature implies, into `out`.
/// `sig` is the signature after its type: C, then the p chain values.
fn ots_candidate(ots: LmOtsType, id: &[u8], q: u32, message: &[u8], sig: &[u8], out: &mut [u8]) {
    let n = ots.hash_bytes();
    let w = ots.width();
    let (p, ls) = ots.chains();
    let (c, ys) = sig.split_at(n);
    let q = q.to_be_bytes();

    // Q || Cksm(Q)
    let mut qc = [0u8; 34];
    let mut digest = Hasher::new(ots.hash());
    digest
        .update(id)
        .update(&q)
        .update(&D_MESG)
        .update(c)
        .update(message);
    digest.finish(&mut qc[..n]);
    let max = (1u32 << w) - 1;
    let coef = |s: &[u8], i: usize| -> u32 {
        let per_byte = 8 / w as usize;
        let byte = s[i / per_byte] as u32;
        let shift = 8 - (w * (i % per_byte) as u32 + w);
        (byte >> shift) & max
    };
    let sum: u32 = (0..n * 8 / w as usize).map(|i| max - coef(&qc, i)).sum();
    qc[n..n + 2].copy_from_slice(&((sum << ls) as u16).to_be_bytes());

    let mut public = Hasher::new(ots.hash());
    public.update(id).update(&q).update(&D_PBLC);
    let mut tmp = [0u8; 32];
    let tmp = &mut tmp[..n];
    for (i, y) in ys.chunks_exact(n).take(p).enumerate() {
        tmp.copy_from_slice(y);
        for j in coef(&qc, i)..max {
            let mut step = Hasher::new(ots.hash());
            step.update(id).update(&q).update(&(i as u16).to_be_bytes());
            step.update(&[j as u8]).update(tmp);
            step.finish(tmp);
        }
        public.update(tmp);
    }
    public.finish(out);
}

/// How a [`PublicKey`]'s signatures are encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Hss,
    Lms,
}

/// An HSS or LMS public key.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    bytes: Vec<u8>,
    format: Format,
}

impl PublicKey {
    /// Load an HSS public key (RFC 8554 Section 6.1): the number of levels,
    /// then the top LMS public key. Its signatures are HSS signatures.
    ///
    /// # Errors
    ///
    /// `Error::InvalidPublicKey` if the levels are not 1 to 8, a type is
    /// unknown, the tree and its one-time signatures use different hashes, or
    /// the length is wrong.
    pub fn new(bytes: Vec<u8>) -> Result<Self> {
        let mut r = Reader(&bytes);
        let levels = r.u32().ok_or(Error::InvalidPublicKey)?;
        if !(1..=MAX_LEVELS).contains(&levels) {
            return Err(Error::InvalidPublicKey);
        }
        LmsKey::read(&mut r).ok_or(Error::InvalidPublicKey)?;
        if !r.0.is_empty() {
            return Err(Error::InvalidPublicKey);
        }
        Ok(Self {
            bytes,
            format: Format::Hss,
        })
    }

    /// Load a single LMS public key (RFC 8554 Section 5.3). Its signatures are
    /// LMS signatures, without the HSS framing.
    ///
    /// # Errors
    ///
    /// `Error::InvalidPublicKey` as for [`new`](Self::new).
    pub fn from_lms(bytes: Vec<u8>) -> Result<Self> {
        let mut r = Reader(&bytes);
        LmsKey::read(&mut r).ok_or(Error::InvalidPublicKey)?;
        if !r.0.is_empty() {
            return Err(Error::InvalidPublicKey);
        }
        Ok(Self {
            bytes,
            format: Format::Lms,
        })
    }

    /// The key as it was loaded.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The number of levels: 1 to 8 for an HSS key, 1 for an LMS key.
    pub fn levels(&self) -> u32 {
        match self.format {
            Format::Hss => u32::from_be_bytes(self.bytes[..4].try_into().unwrap_or_default()),
            Format::Lms => 1,
        }
    }

    /// The top tree's parameter set.
    pub fn lms_type(&self) -> LmsType {
        self.top().lms
    }

    /// The top tree's one-time signature parameter set.
    pub fn ots_type(&self) -> LmOtsType {
        self.top().ots
    }

    fn top(&self) -> LmsKey<'_> {
        let start = if self.format == Format::Hss { 4 } else { 0 };
        LmsKey::read(&mut Reader(&self.bytes[start..])).expect("checked when loaded")
    }
}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PublicKey")
            .field("levels", &self.levels())
            .field("lms_type", &self.lms_type())
            .field("ots_type", &self.ots_type())
            .finish()
    }
}

/// Verify an HSS or LMS signature (RFC 8554 Algorithms 6a and 6b), in the
/// format of the key: see [`PublicKey::new`] and [`PublicKey::from_lms`].
///
/// Returns `false` for any signature that is not valid, including one that is
/// malformed, has the wrong length, or uses other parameter sets than the key.
/// The lower levels of an HSS signature may use any parameter sets.
pub fn verify(public_key: &PublicKey, message: &[u8], signature: &[u8]) -> bool {
    let mut sig = Reader(signature);
    let valid = match public_key.format {
        Format::Lms => public_key.top().verify(message, &mut sig),
        Format::Hss => verify_hss(public_key, message, &mut sig),
    };
    valid && sig.0.is_empty()
}

fn verify_hss(public_key: &PublicKey, message: &[u8], sig: &mut Reader<'_>) -> bool {
    let levels = public_key.levels();
    if sig.u32() != Some(levels - 1) {
        return false;
    }
    let mut key = public_key.top();
    for _ in 1..levels {
        // Each level signs the encoded public key of the next.
        let Some(signed) = signed_key_parts(sig) else {
            return false;
        };
        let (lms_sig, child) = signed;
        let mut child_reader = Reader(child);
        let Some(next) = LmsKey::read(&mut child_reader) else {
            return false;
        };
        if !key.verify(child, &mut Reader(lms_sig)) {
            return false;
        }
        key = next;
    }
    key.verify(message, sig)
}

/// Split the next signed public key of an HSS signature into the LMS signature
/// and the encoded public key it signs. Their lengths follow from the types
/// they contain.
fn signed_key_parts<'a>(sig: &mut Reader<'a>) -> Option<(&'a [u8], &'a [u8])> {
    let start = sig.0;
    let mut r = Reader(start);
    r.take(4)?; // q
    let ots = LmOtsType::from_code(r.u32()?)?;
    r.take(ots.signature_bytes() - 4)?;
    let lms = LmsType::from_code(r.u32()?)?;
    r.take(lms.hash_bytes() * lms.height() as usize)?;
    let sig_len = start.len() - r.0.len();
    let lms_sig = sig.take(sig_len)?;
    let mut k = Reader(sig.0);
    let child_lms = LmsType::from_code(k.u32()?)?;
    let child = sig.take(4 + 4 + 16 + child_lms.hash_bytes())?;
    Some((lms_sig, child))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_codes_round_trip() {
        for (i, t) in LMS_TYPES.iter().enumerate() {
            assert_eq!(t.code(), i as u32 + 5);
            assert_eq!(LmsType::from_code(t.code()), Some(*t));
        }
        for (i, t) in OTS_TYPES.iter().enumerate() {
            assert_eq!(t.code(), i as u32 + 1);
            assert_eq!(LmOtsType::from_code(t.code()), Some(*t));
        }
        for code in [0, 4, 0x19, u32::MAX] {
            assert_eq!(LmsType::from_code(code), None);
        }
        for code in [0, 0x11, u32::MAX] {
            assert_eq!(LmOtsType::from_code(code), None);
        }
    }

    #[test]
    fn parameters_match_the_tables() {
        use LmOtsType::*;
        use LmsType::*;
        assert_eq!((Sha256M32H5.height(), Sha256M32H5.hash_bytes()), (5, 32));
        assert_eq!((Sha256M24H25.height(), Sha256M24H25.hash_bytes()), (25, 24));
        assert_eq!((ShakeM32H15.height(), ShakeM32H15.hash_bytes()), (15, 32));
        assert_eq!((ShakeM24H10.height(), ShakeM24H10.hash_bytes()), (10, 24));
        assert_eq!(Sha256M24H5.hash(), HashFn::Sha256);
        assert_eq!(ShakeM32H5.hash(), HashFn::Shake256);
        // RFC 8554 Table 1 and SP 800-208 Table 2: (n, w, p, ls).
        let rows = [
            (Sha256N32W1, 32, 1, 265, 7),
            (Sha256N32W8, 32, 8, 34, 0),
            (Sha256N24W2, 24, 2, 101, 6),
            (Sha256N24W4, 24, 4, 51, 4),
            (ShakeN32W2, 32, 2, 133, 6),
            (ShakeN32W4, 32, 4, 67, 4),
            (ShakeN24W1, 24, 1, 200, 8),
            (ShakeN24W8, 24, 8, 26, 0),
        ];
        for (t, n, w, p, ls) in rows {
            assert_eq!((t.hash_bytes(), t.width(), t.chains()), (n, w, (p, ls)));
        }
        assert_eq!(Sha256N32W1.hash(), HashFn::Sha256);
        assert_eq!(ShakeN24W8.hash(), HashFn::Shake256);
    }
}
