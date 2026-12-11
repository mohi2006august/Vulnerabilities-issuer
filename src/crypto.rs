//! Random tokens and AES-256-GCM sealing of evidence at rest.

use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};

use crate::{
    error::{Error, invalid},
    intel,
};

/// Prefix of sealed evidence: magic, format version.
const SEALED_MAGIC: &[u8; 4] = b"BRE1";

/// Hex encoding of `bytes` random bytes from the operating system's CSPRNG.
pub(crate) fn random_hex(bytes: usize) -> Result<String, Error> {
    let mut buffer = vec![0; bytes];
    SystemRandom::new()
        .fill(&mut buffer)
        .map_err(|_| invalid("the system random number generator failed"))?;
    Ok(intel::hex(&buffer))
}

/// Parses a 256-bit key written as 64 hexadecimal characters.
pub(crate) fn parse_key(hex: &str) -> Result<LessSafeKey, Error> {
    let hex = hex.trim();
    let bytes = (hex.len() == 64)
        .then(|| {
            (0..64)
                .step_by(2)
                .map(|index| u8::from_str_radix(hex.get(index..index + 2)?, 16).ok())
                .collect::<Option<Vec<_>>>()
        })
        .flatten()
        .ok_or_else(|| invalid("the evidence key must be 64 hexadecimal characters"))?;
    let key = UnboundKey::new(&AES_256_GCM, &bytes).map_err(|_| invalid("invalid evidence key"))?;
    Ok(LessSafeKey::new(key))
}

pub(crate) fn is_sealed(bytes: &[u8]) -> bool {
    bytes.starts_with(SEALED_MAGIC)
}

/// Encrypts `plaintext`, binding it to `context` (the finding ID) so sealed
/// evidence cannot be moved to another finding undetected.
pub(crate) fn seal(key: &LessSafeKey, context: &str, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let mut nonce = [0; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| invalid("the system random number generator failed"))?;
    let mut contents = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(context.as_bytes()),
        &mut contents,
    )
    .map_err(|_| invalid("evidence encryption failed"))?;
    Ok([SEALED_MAGIC.as_slice(), &nonce, &contents].concat())
}

pub(crate) fn open(key: &LessSafeKey, context: &str, sealed: &[u8]) -> Result<Vec<u8>, Error> {
    let body = sealed
        .strip_prefix(SEALED_MAGIC.as_slice())
        .filter(|body| body.len() >= NONCE_LEN)
        .ok_or_else(|| invalid("evidence is not in the sealed format"))?;
    let (nonce, ciphertext) = body.split_at(NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| invalid("invalid nonce"))?;
    let mut contents = ciphertext.to_vec();
    let plaintext = key
        .open_in_place(nonce, Aad::from(context.as_bytes()), &mut contents)
        .map_err(|_| invalid("evidence could not be decrypted: wrong key or altered data"))?;
    Ok(plaintext.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_evidence_needs_the_key_and_the_same_finding() {
        let key = parse_key(&random_hex(32).unwrap()).unwrap();
        let sealed = seal(&key, "finding-1", b"secret evidence").unwrap();
        assert!(is_sealed(&sealed));
        assert_eq!(
            open(&key, "finding-1", &sealed).unwrap(),
            b"secret evidence"
        );
        assert!(open(&key, "finding-2", &sealed).is_err());
        let other = parse_key(&random_hex(32).unwrap()).unwrap();
        assert!(open(&other, "finding-1", &sealed).is_err());
        let mut altered = sealed.clone();
        *altered.last_mut().unwrap() ^= 1;
        assert!(open(&key, "finding-1", &altered).is_err());
        assert!(parse_key("abc").is_err());
        assert_ne!(random_hex(16).unwrap(), random_hex(16).unwrap());
    }
}
