//! The classical side: Ethereum-style transactions for Hedera's JSON-RPC
//! relay. The secp256k1 "fee key" only pays gas; it never controls money in
//! the vault, which moves only with the two post-quantum signatures.

use k256::ecdsa::SigningKey;
use sha3::{Digest, Keccak256};
use zeroize::Zeroizing;

/// 1 tinybar in weibars, the unit of `value` and `gasPrice` on the relay.
pub const WEIBAR_PER_TINYBAR: u128 = 10_000_000_000;

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

pub type Address = [u8; 20];

/// `0x`-prefixed EIP-55 checksummed hex.
pub fn checksum(addr: &Address) -> String {
    let lower = hex::encode(addr);
    let h = keccak256(lower.as_bytes());
    let mut out = String::from("0x");
    for (i, c) in lower.chars().enumerate() {
        let nibble = (h[i / 2] >> (4 * (1 - (i % 2)))) & 0x0f;
        out.push(if c.is_ascii_alphabetic() && nibble >= 8 { c.to_ascii_uppercase() } else { c });
    }
    out
}

pub fn parse_address(s: &str) -> Option<Address> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    hex::decode(s).ok()?.try_into().ok()
}

/// The fee-paying account's key.
pub struct FeeKey(SigningKey);

impl FeeKey {
    pub fn from_bytes(secret: &[u8; 32]) -> Option<Self> {
        SigningKey::from_slice(secret).ok().map(Self)
    }

    pub fn address(&self) -> Address {
        let point = self.0.verifying_key().to_encoded_point(false);
        let h = keccak256(&point.as_bytes()[1..]);
        h[12..].try_into().expect("20 bytes")
    }

    /// The secret scalar, for wallets that want to export the fee account.
    pub fn secret(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes().into())
    }
}

// -- RLP -------------------------------------------------------------------

fn length_prefix(offset: u8, len: usize) -> Vec<u8> {
    if len < 56 {
        vec![offset + len as u8]
    } else {
        let be = trim(&(len as u64).to_be_bytes()).to_vec();
        let mut out = vec![offset + 55 + be.len() as u8];
        out.extend(be);
        out
    }
}

fn trim(b: &[u8]) -> &[u8] {
    let first = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    &b[first..]
}

fn rlp_bytes(b: &[u8]) -> Vec<u8> {
    if b.len() == 1 && b[0] < 0x80 {
        return vec![b[0]];
    }
    let mut out = length_prefix(0x80, b.len());
    out.extend_from_slice(b);
    out
}

fn rlp_uint(v: u128) -> Vec<u8> {
    rlp_bytes(trim(&v.to_be_bytes()))
}

fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload: Vec<u8> = items.concat();
    let mut out = length_prefix(0xc0, payload.len());
    out.extend(payload);
    out
}

/// A legacy (type 0) transaction signed under EIP-155.
#[derive(Clone, Debug)]
pub struct LegacyTx {
    pub nonce: u64,
    /// Weibars per gas.
    pub gas_price: u128,
    pub gas: u64,
    /// `None` creates a contract.
    pub to: Option<Address>,
    /// Weibars.
    pub value: u128,
    pub data: Vec<u8>,
    pub chain_id: u64,
}

impl LegacyTx {
    fn fields(&self) -> Vec<Vec<u8>> {
        vec![
            rlp_uint(self.nonce as u128),
            rlp_uint(self.gas_price),
            rlp_uint(self.gas as u128),
            rlp_bytes(self.to.as_ref().map(|a| &a[..]).unwrap_or(&[])),
            rlp_uint(self.value),
            rlp_bytes(&self.data),
        ]
    }

    pub fn signing_hash(&self) -> [u8; 32] {
        let mut f = self.fields();
        f.extend([rlp_uint(self.chain_id as u128), rlp_uint(0), rlp_uint(0)]);
        keccak256(&rlp_list(&f))
    }

    /// The raw signed transaction for `eth_sendRawTransaction`.
    pub fn sign(&self, key: &FeeKey) -> Vec<u8> {
        let hash = self.signing_hash();
        let (sig, recid) = key.0.sign_prehash_recoverable(&hash).expect("a 32-byte prehash always signs");
        let rs = sig.to_bytes();
        let v = recid.to_byte() as u128 + 35 + 2 * self.chain_id as u128;
        let mut f = self.fields();
        f.extend([rlp_uint(v), rlp_bytes(trim(&rs[..32])), rlp_bytes(trim(&rs[32..]))]);
        rlp_list(&f)
    }
}

/// The address of a contract created by `sender` at `nonce` (CREATE).
pub fn create_address(sender: &Address, nonce: u64) -> Address {
    let h = keccak256(&rlp_list(&[rlp_bytes(sender), rlp_uint(nonce as u128)]));
    h[12..].try_into().expect("20 bytes")
}

#[cfg(test)]
mod tests {
    use super::*;

    // The example in EIP-155 itself.
    #[test]
    fn eip155_example() {
        let key = FeeKey::from_bytes(&[0x46; 32]).unwrap();
        let tx = LegacyTx {
            nonce: 9,
            gas_price: 20_000_000_000,
            gas: 21_000,
            to: Some([0x35; 20]),
            value: 1_000_000_000_000_000_000,
            data: vec![],
            chain_id: 1,
        };
        assert_eq!(hex::encode(tx.signing_hash()), "daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53");
        assert_eq!(
            hex::encode(tx.sign(&key)),
            "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
        );
        assert_eq!(checksum(&key.address()), "0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F");
    }

    #[test]
    fn eip55_checksums() {
        let a = parse_address("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").unwrap();
        assert_eq!(checksum(&a), "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");
    }

    #[test]
    fn create_addresses() {
        // Well-known: the first contract of 0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0.
        let s = parse_address("0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0").unwrap();
        assert_eq!(hex::encode(create_address(&s, 0)), "cd234a471b72ba2f1ccf0a70fcaba648a5eecd8d");
        assert_eq!(hex::encode(create_address(&s, 1)), "343c43a37d37dff08ae8c4a11544c718abb4fcf8");
    }
}
