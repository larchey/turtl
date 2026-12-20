//! The algorithms of FIPS 205: WOTS+, XMSS, the hypertree and FORS.
//!
//! The only secrets are SK.seed, SK.prf and what PRF derives from them. They are
//! hashed and copied, and never decide a branch or an index. Which leaf of which
//! tree signs follows from the message digest, which is public.

use super::params::Params;
use crate::security::declassify::declassify_slice;
use alloc::{vec, vec::Vec};
use sha2::{Digest, Sha256, Sha512};
use sha3::{
    digest::{ExtendableOutput, XofReader},
    Shake256,
};
use zeroize::{Zeroize, Zeroizing};

/// A hash value. Only the first n bytes are used, the others stay zero.
pub(super) type Node = [u8; 32];

/// Number of hashes in a full WOTS+ chain (w - 1).
const CHAIN: u32 = 15;

/// Address types (FIPS 205 Section 4.2).
#[derive(Clone, Copy)]
enum Kind {
    WotsHash = 0,
    WotsPk = 1,
    Tree = 2,
    ForsTree = 3,
    ForsRoots = 4,
    WotsPrf = 5,
    ForsPrf = 6,
}

/// The address that makes every hash call different (ADRS in FIPS 205).
#[derive(Clone, Copy)]
struct Address([u8; 32]);

impl Address {
    fn new(layer: u32, tree: u64) -> Self {
        let mut a = Self([0; 32]);
        a.put(0, layer);
        // The tree field has 12 bytes; no parameter set needs more than 8.
        a.0[8..16].copy_from_slice(&tree.to_be_bytes());
        a
    }

    fn put(&mut self, at: usize, value: u32) {
        self.0[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }

    /// The same tree, with another type, key pair, and the rest cleared.
    fn with(mut self, kind: Kind, key_pair: u32) -> Self {
        self.0[16..].fill(0);
        self.put(16, kind as u32);
        self.put(20, key_pair);
        self
    }

    /// Chain address, or the height of a node.
    fn set_chain_or_height(&mut self, value: u32) {
        self.put(24, value);
    }

    /// Hash address, or the index of a node.
    fn set_hash_or_index(&mut self, value: u32) {
        self.put(28, value);
    }

    /// The 22-byte form that the SHA-2 sets hash (ADRSc, FIPS 205 Section 11.2).
    fn compressed(&self) -> [u8; 22] {
        let mut c = [0; 22];
        c[0] = self.0[3];
        c[1..9].copy_from_slice(&self.0[8..16]);
        c[9] = self.0[19];
        c[10..].copy_from_slice(&self.0[20..]);
        c
    }
}

fn shake(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::default();
    parts
        .iter()
        .for_each(|p| sha3::digest::Update::update(&mut h, p));
    h.finalize_xof().read(out);
}

/// `out.len()` bytes of the hash of `parts`. The state and the digest are wiped.
fn digest<D: Digest>(mut h: D, parts: &[&[u8]], out: &mut [u8]) {
    parts.iter().for_each(|p| Digest::update(&mut h, p));
    let mut full = h.finalize();
    out.copy_from_slice(&full[..out.len()]);
    full.as_mut_slice().zeroize();
}

/// MGF1 (RFC 8017 Appendix B.2.1), which fills `out`.
fn mgf1<D: Digest + Clone>(seed: &[&[u8]], out: &mut [u8]) {
    let mut h = D::new();
    seed.iter().for_each(|p| Digest::update(&mut h, p));
    for (counter, block) in (0u32..).zip(out.chunks_mut(<D as Digest>::output_size())) {
        digest(h.clone(), &[&counter.to_be_bytes()], block);
    }
}

/// HMAC (RFC 2104) with a key shorter than the block, as `out.len()` bytes.
fn hmac<D: Digest + sha2::digest::block_api::BlockSizeUser>(
    key: &[u8],
    message: &[&[u8]],
    out: &mut [u8],
) {
    let block = <D as sha2::digest::block_api::BlockSizeUser>::block_size();
    let mut pad = Zeroizing::new([0u8; 128]);
    let pad = &mut pad[..block];
    let mut inner = Zeroizing::new([0u8; 64]);
    let inner = &mut inner[..<D as Digest>::output_size()];

    pad[..key.len()].copy_from_slice(key);
    pad.iter_mut().for_each(|b| *b ^= 0x36);
    digest(D::new(), &[&[&*pad], message].concat(), inner);
    pad.iter_mut().for_each(|b| *b ^= 0x36 ^ 0x5c);
    digest(D::new(), &[pad, inner], out);
}

/// SHA-256 and SHA-512 after PK.seed and the zeros that fill its block: every
/// tweakable hash of the SHA-2 sets starts with them (FIPS 205 Section 11.2).
struct Sha2Prefix {
    short: Sha256,
    long: Sha512,
}

impl Sha2Prefix {
    fn new(pk_seed: &[u8]) -> Self {
        let zeros = [0u8; 128];
        let mut short = Sha256::new();
        Digest::update(&mut short, pk_seed);
        Digest::update(&mut short, &zeros[..64 - pk_seed.len()]);
        let mut long = Sha512::new();
        Digest::update(&mut long, pk_seed);
        Digest::update(&mut long, &zeros[..128 - pk_seed.len()]);
        Self { short, long }
    }
}

/// Which FORS leaves and which hypertree leaf sign a message.
struct Selection {
    /// One leaf index per FORS tree.
    fors: Vec<u32>,
    tree: u64,
    leaf: u32,
}

/// One parameter set together with PK.seed, which goes into every hash.
struct Scheme<'a> {
    p: Params,
    pk_seed: &'a [u8],
    sha2: Option<Sha2Prefix>,
}

impl<'a> Scheme<'a> {
    fn new(p: Params, pk_seed: &'a [u8]) -> Self {
        let sha2 = p.sha2.then(|| Sha2Prefix::new(pk_seed));
        Self { p, pk_seed, sha2 }
    }

    /// F, H, T_l and PRF. With SHAKE all are SHAKE256(PK.seed || ADRS || input).
    /// With SHA-2 they hash PK.seed, zeros up to a block, ADRSc and the input:
    /// with SHA-256 for category 1, and for F and PRF, whose input is one
    /// n-byte value; with SHA-512 otherwise.
    fn hash(&self, address: &Address, input: &[u8]) -> Node {
        let mut out = [0; 32];
        let n = self.p.n;
        match &self.sha2 {
            None => shake(&[self.pk_seed, &address.0, input], &mut out[..n]),
            Some(prefix) => {
                let parts: [&[u8]; 2] = [&address.compressed(), input];
                if n == 16 || input.len() == n {
                    digest(prefix.short.clone(), &parts, &mut out[..n]);
                } else {
                    digest(prefix.long.clone(), &parts, &mut out[..n]);
                }
            }
        }
        out
    }

    /// The parent of two nodes.
    fn parent(&self, address: &Address, left: &Node, right: &Node) -> Node {
        let mut both = [0; 64];
        both[..self.p.n].copy_from_slice(&left[..self.p.n]);
        both[self.p.n..2 * self.p.n].copy_from_slice(&right[..self.p.n]);
        self.hash(address, &both[..2 * self.p.n])
    }

    fn node(&self, bytes: &[u8]) -> Node {
        let mut node = [0; 32];
        node[..self.p.n].copy_from_slice(bytes);
        node
    }

    /// Walks a chain from position `start` to `end` (Algorithm 5).
    ///
    /// In place, so that the caller's `Zeroizing` also covers the values in
    /// between: whoever knows an early one can forge.
    fn chain(&self, x: &mut Node, start: u32, end: u32, address: &mut Address) {
        for i in start..end {
            address.set_hash_or_index(i);
            *x = self.hash(address, &x[..self.p.n]);
        }
    }

    /// The message in base 16, followed by its checksum.
    fn wots_digits(&self, message: &Node) -> Vec<u32> {
        let mut digits = Vec::with_capacity(self.p.wots_len());
        for b in &message[..self.p.n] {
            digits.extend([u32::from(b >> 4), u32::from(b & 15)]);
        }
        let checksum: u32 = digits.iter().map(|d| CHAIN - d).sum();
        digits.extend([checksum >> 8, checksum >> 4 & 15, checksum & 15]);
        digits
    }

    /// The secret start of chain `i` of a WOTS+ key.
    fn wots_secret(&self, sk_seed: &[u8], at: &Address, leaf: u32, i: u32) -> Zeroizing<Node> {
        let mut address = at.with(Kind::WotsPrf, leaf);
        address.set_chain_or_height(i);
        Zeroizing::new(self.hash(&address, sk_seed))
    }

    /// The WOTS+ public key of a leaf, from the ends of its chains.
    fn wots_compress(&self, ends: &[u8], at: &Address, leaf: u32) -> Node {
        self.hash(&at.with(Kind::WotsPk, leaf), ends)
    }

    /// Algorithm 6. `at` is the address of the tree that `leaf` is in.
    fn wots_public_key(&self, sk_seed: &[u8], at: &Address, leaf: u32) -> Node {
        let mut address = at.with(Kind::WotsHash, leaf);
        let mut ends = Vec::with_capacity(self.p.wots_len() * self.p.n);
        for i in 0..self.p.wots_len() as u32 {
            let mut link = self.wots_secret(sk_seed, at, leaf, i);
            address.set_chain_or_height(i);
            self.chain(&mut link, 0, CHAIN, &mut address);
            ends.extend_from_slice(&link[..self.p.n]);
        }
        self.wots_compress(&ends, at, leaf)
    }

    /// Algorithm 7. `message` is public: it decides how far each chain goes.
    fn wots_sign(
        &self,
        message: &Node,
        sk_seed: &[u8],
        at: &Address,
        leaf: u32,
        out: &mut Vec<u8>,
    ) {
        let mut address = at.with(Kind::WotsHash, leaf);
        for (i, digit) in (0..).zip(self.wots_digits(message)) {
            let mut link = self.wots_secret(sk_seed, at, leaf, i);
            address.set_chain_or_height(i);
            self.chain(&mut link, 0, digit, &mut address);
            out.extend_from_slice(&link[..self.p.n]);
        }
    }

    /// Algorithm 8.
    fn wots_public_key_from_signature(
        &self,
        signature: &[u8],
        message: &Node,
        at: &Address,
        leaf: u32,
    ) -> Node {
        let mut address = at.with(Kind::WotsHash, leaf);
        let mut ends = Vec::with_capacity(signature.len());
        let links = signature.chunks_exact(self.p.n);
        for ((i, digit), link) in (0..).zip(self.wots_digits(message)).zip(links) {
            address.set_chain_or_height(i);
            let mut link = self.node(link);
            self.chain(&mut link, digit, CHAIN, &mut address);
            ends.extend_from_slice(&link[..self.p.n]);
        }
        self.wots_compress(&ends, at, leaf)
    }

    /// Root of the tree over `nodes`, and the authentication path of leaf
    /// `target` appended to `path`. The first leaf has index `first` within its
    /// layer, and `address` the type of the tree.
    fn tree(
        &self,
        mut nodes: Vec<Node>,
        first: u32,
        target: u32,
        mut address: Address,
        path: &mut Vec<u8>,
    ) -> Node {
        let mut height = 0;
        while nodes.len() > 1 {
            path.extend_from_slice(&nodes[(target >> height ^ 1) as usize][..self.p.n]);
            height += 1;
            address.set_chain_or_height(height);
            for i in 0..nodes.len() / 2 {
                address.set_hash_or_index((first >> height) + i as u32);
                nodes[i] = self.parent(&address, &nodes[2 * i], &nodes[2 * i + 1]);
            }
            nodes.truncate(nodes.len() / 2);
        }
        nodes[0]
    }

    /// Root of the tree that has `leaf` at index `index` of its layer, given the
    /// authentication path.
    fn root_from_path(
        &self,
        leaf: Node,
        mut index: u32,
        mut address: Address,
        path: &[u8],
    ) -> Node {
        let mut node = leaf;
        for (height, sibling) in (1..).zip(path.chunks_exact(self.p.n)) {
            let sibling = self.node(sibling);
            let right = index & 1 == 1;
            index >>= 1;
            address.set_chain_or_height(height);
            address.set_hash_or_index(index);
            node = if right {
                self.parent(&address, &sibling, &node)
            } else {
                self.parent(&address, &node, &sibling)
            };
        }
        node
    }

    /// Root of one tree of the hypertree, with the authentication path of `leaf`
    /// (Algorithms 9 and 10).
    fn xmss_tree(&self, sk_seed: &[u8], at: &Address, leaf: u32, path: &mut Vec<u8>) -> Node {
        let leaves = (0..1 << self.p.hp)
            .map(|i| self.wots_public_key(sk_seed, at, i))
            .collect();
        self.tree(leaves, 0, leaf, at.with(Kind::Tree, 0), path)
    }

    /// Algorithm 12. Returns the root of the top tree.
    fn hypertree_sign(
        &self,
        mut message: Node,
        sk_seed: &[u8],
        mut tree: u64,
        mut leaf: u32,
        out: &mut Vec<u8>,
    ) -> Node {
        for layer in 0..self.p.d as u32 {
            let at = Address::new(layer, tree);
            // Public: anyone can compute it from the signature.
            declassify_slice(&mut message);
            self.wots_sign(&message, sk_seed, &at, leaf, out);
            message = self.xmss_tree(sk_seed, &at, leaf, out);
            (tree, leaf) = self.next_layer(tree);
        }
        message
    }

    /// Algorithm 13, up to the comparison with PK.root.
    fn hypertree_root(
        &self,
        mut message: Node,
        signature: &[u8],
        mut tree: u64,
        mut leaf: u32,
    ) -> Node {
        for (layer, part) in (0..).zip(signature.chunks_exact(self.p.xmss_bytes())) {
            let at = Address::new(layer, tree);
            let (wots, path) = part.split_at(self.p.wots_len() * self.p.n);
            let key = self.wots_public_key_from_signature(wots, &message, &at, leaf);
            message = self.root_from_path(key, leaf, at.with(Kind::Tree, 0), path);
            (tree, leaf) = self.next_layer(tree);
        }
        message
    }

    /// Where the root of tree number `tree` is signed, one layer up.
    fn next_layer(&self, tree: u64) -> (u64, u32) {
        (tree >> self.p.hp, (tree & ((1 << self.p.hp) - 1)) as u32)
    }

    /// Algorithm 16. Returns the FORS public key.
    fn fors_sign(&self, s: &Selection, sk_seed: &[u8], out: &mut Vec<u8>) -> Node {
        let at = Address::new(0, s.tree);
        let mut roots = Vec::with_capacity(self.p.k * self.p.n);
        for (tree, &target) in (0u32..).zip(&s.fors) {
            let first = tree << self.p.a;
            let secret = |i: u32| {
                let mut address = at.with(Kind::ForsPrf, s.leaf);
                address.set_hash_or_index(first + i);
                Zeroizing::new(self.hash(&address, sk_seed))
            };
            let mut address = at.with(Kind::ForsTree, s.leaf);
            let leaves = (0..1 << self.p.a)
                .map(|i| {
                    address.set_hash_or_index(first + i);
                    self.hash(&address, &secret(i)[..self.p.n])
                })
                .collect();
            out.extend_from_slice(&secret(target)[..self.p.n]);
            let root = self.tree(leaves, first, target, address, out);
            roots.extend_from_slice(&root[..self.p.n]);
        }
        self.hash(&at.with(Kind::ForsRoots, s.leaf), &roots)
    }

    /// Algorithm 17.
    fn fors_public_key_from_signature(&self, s: &Selection, signature: &[u8]) -> Node {
        let at = Address::new(0, s.tree);
        let mut roots = Vec::with_capacity(self.p.k * self.p.n);
        let parts = signature.chunks_exact((1 + self.p.a) * self.p.n);
        for ((tree, &target), part) in (0u32..).zip(&s.fors).zip(parts) {
            let (secret, path) = part.split_at(self.p.n);
            let index = (tree << self.p.a) + target;
            let mut address = at.with(Kind::ForsTree, s.leaf);
            address.set_hash_or_index(index);
            let leaf = self.hash(&address, secret);
            let root = self.root_from_path(leaf, index, address, path);
            roots.extend_from_slice(&root[..self.p.n]);
        }
        self.hash(&at.with(Kind::ForsRoots, s.leaf), &roots)
    }

    /// Hashes the message and splits the digest (Algorithm 19, lines 5 to 10).
    fn select(&self, r: &[u8], pk_root: &[u8], message: &[&[u8]]) -> Selection {
        let tree_bits = self.p.hp * (self.p.d - 1);
        let (fors_bytes, tree_bytes) = ((self.p.k * self.p.a).div_ceil(8), tree_bits.div_ceil(8));
        let mut digest = vec![0; fors_bytes + tree_bytes + self.p.hp.div_ceil(8)];
        let parts = [&[r, self.pk_seed, pk_root], message].concat();
        // H_msg (FIPS 205 Section 11)
        if !self.p.sha2 {
            shake(&parts, &mut digest);
        } else if self.p.n == 16 {
            let mut inner = [0; 32];
            self::digest(Sha256::new(), &parts, &mut inner);
            mgf1::<Sha256>(&[r, self.pk_seed, &inner], &mut digest);
        } else {
            let mut inner = [0; 64];
            self::digest(Sha512::new(), &parts, &mut inner);
            mgf1::<Sha512>(&[r, self.pk_seed, &inner], &mut digest);
        }

        let number = |bytes: &[u8]| bytes.iter().fold(0, |acc, &b| acc << 8 | u64::from(b));
        let (fors, rest) = digest.split_at(fors_bytes);
        let (tree, leaf) = rest.split_at(tree_bytes);
        let bit = |i: usize| u32::from(fors[i / 8] >> (7 - i % 8) & 1);
        Selection {
            fors: (0..self.p.k)
                .map(|t| (0..self.p.a).fold(0, |acc, i| acc << 1 | bit(t * self.p.a + i)))
                .collect(),
            tree: number(tree) & (u64::MAX >> (64 - tree_bits)),
            leaf: (number(leaf) & ((1 << self.p.hp) - 1)) as u32,
        }
    }
}

/// PK.root (Algorithm 18).
pub(super) fn public_root(p: Params, sk_seed: &[u8], pk_seed: &[u8]) -> Node {
    let scheme = Scheme::new(p, pk_seed);
    let top = Address::new(p.d as u32 - 1, 0);
    let mut root = scheme.xmss_tree(sk_seed, &top, 0, &mut Vec::new());
    declassify_slice(&mut root);
    root
}

/// Algorithm 19. `None` if the private key is damaged, so that the signature
/// would not verify.
pub(super) fn sign(
    p: Params,
    private_key: &[u8],
    message: &[&[u8]],
    opt_rand: &[u8],
) -> Option<Vec<u8>> {
    let (sk_seed, rest) = private_key.split_at(p.n);
    let (sk_prf, rest) = rest.split_at(p.n);
    let (pk_seed, pk_root) = rest.split_at(p.n);
    let scheme = Scheme::new(p, pk_seed);

    // PRF_msg (FIPS 205 Section 11)
    let mut r = [0; 32];
    let parts = [&[opt_rand], message].concat();
    if !p.sha2 {
        shake(&[&[sk_prf], &parts[..]].concat(), &mut r[..p.n]);
    } else if p.n == 16 {
        hmac::<Sha256>(sk_prf, &parts, &mut r[..p.n]);
    } else {
        hmac::<Sha512>(sk_prf, &parts, &mut r[..p.n]);
    }
    declassify_slice(&mut r); // part of the signature
    let r = &r[..p.n];

    let mut signature = Vec::with_capacity(p.n + p.fors_bytes() + p.d * p.xmss_bytes());
    signature.extend_from_slice(r);
    let s = scheme.select(r, pk_root, message);
    let fors_key = scheme.fors_sign(&s, sk_seed, &mut signature);
    let mut root = scheme.hypertree_sign(fors_key, sk_seed, s.tree, s.leaf, &mut signature);
    declassify_slice(&mut root); // the public key
    (&root[..p.n] == pk_root).then_some(signature)
}

/// Algorithm 20. All inputs are public.
pub(super) fn verify(p: Params, public_key: &[u8], message: &[&[u8]], signature: &[u8]) -> bool {
    let (pk_seed, pk_root) = public_key.split_at(p.n);
    let scheme = Scheme::new(p, pk_seed);
    let (r, rest) = signature.split_at(p.n);
    let (fors, hypertree) = rest.split_at(p.fors_bytes());
    let s = scheme.select(r, pk_root, message);
    let fors_key = scheme.fors_public_key_from_signature(&s, fors);
    let root = scheme.hypertree_root(fors_key, hypertree, s.tree, s.leaf);
    &root[..p.n] == pk_root
}
