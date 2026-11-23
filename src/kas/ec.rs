use crate::Error;
use openssl::{
    derive::Deriver,
    ec::{EcGroup, EcKey},
    ecdsa::EcdsaSig,
    md::Md,
    nid::Nid,
    pkey::{Id, PKey, Private, Public},
    pkey_ctx::PkeyCtx,
    rand::rand_bytes,
    sha::sha256,
    symm::{Cipher, decrypt_aead, encrypt_aead},
};
use zeroize::Zeroizing;

const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const KEY_LEN: usize = 32;
pub(super) const WRAPPED_LEN: usize = NONCE_LEN + KEY_LEN + TAG_LEN;

pub(super) fn keypair() -> Result<PKey<Private>, Error> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    Ok(PKey::from_ec_key(EcKey::generate(&group)?)?)
}

pub(super) fn public_key(pem: &str) -> Result<PKey<Public>, Error> {
    let invalid = || Error::Invalid("expected a P-256 public key");
    let key = PKey::public_key_from_pem(pem.as_bytes()).map_err(|_| invalid())?;
    let ec = key.ec_key().map_err(|_| invalid())?;
    if ec.group().curve_name() != Some(Nid::X9_62_PRIME256V1) || ec.check_key().is_err() {
        return Err(invalid());
    }
    Ok(key)
}

fn wrapping_key(
    private: &PKey<Private>,
    peer: &PKey<Public>,
) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
    let mut deriver = Deriver::new(private)?;
    deriver.set_peer(peer)?;
    let secret = Zeroizing::new(deriver.derive_to_vec()?);
    let mut hkdf = PkeyCtx::new_id(Id::HKDF)?;
    hkdf.derive_init()?;
    hkdf.set_hkdf_md(Md::sha256())?;
    hkdf.set_hkdf_salt(&sha256(b"TDF"))?;
    hkdf.set_hkdf_key(&secret)?;
    let mut key = Zeroizing::new([0; KEY_LEN]);
    if hkdf.derive(Some(key.as_mut()))? != KEY_LEN {
        return Err(Error::Crypto);
    }
    Ok(key)
}

pub(super) fn wrap(peer: &PKey<Public>, dek: &[u8; KEY_LEN]) -> Result<(String, Vec<u8>), Error> {
    let private = keypair()?;
    let key = wrapping_key(&private, peer)?;
    let mut nonce = [0; NONCE_LEN];
    let mut tag = [0; TAG_LEN];
    rand_bytes(&mut nonce)?;
    let ciphertext = encrypt_aead(
        Cipher::aes_256_gcm(),
        key.as_ref(),
        Some(&nonce),
        &[],
        dek,
        &mut tag,
    )?;
    let mut wrapped = Vec::with_capacity(WRAPPED_LEN);
    wrapped.extend_from_slice(&nonce);
    wrapped.extend_from_slice(&ciphertext);
    wrapped.extend_from_slice(&tag);
    let pem = String::from_utf8(private.public_key_to_pem()?).map_err(|_| Error::Crypto)?;
    Ok((pem, wrapped))
}

pub(super) fn unwrap(
    private: &PKey<Private>,
    peer: &PKey<Public>,
    wrapped: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
    if wrapped.len() != WRAPPED_LEN {
        return Err(Error::Kas("invalid P-256 wrapped key length"));
    }
    let key = wrapping_key(private, peer)?;
    let (nonce, encrypted) = wrapped.split_at(NONCE_LEN);
    let (ciphertext, tag) = encrypted.split_at(KEY_LEN);
    let plaintext = Zeroizing::new(
        decrypt_aead(
            Cipher::aes_256_gcm(),
            key.as_ref(),
            Some(nonce),
            &[],
            ciphertext,
            tag,
        )
        .map_err(|_| Error::Kas("invalid P-256 wrapped key authentication tag"))?,
    );
    let mut dek = Zeroizing::new([0; KEY_LEN]);
    dek.copy_from_slice(&plaintext);
    Ok(dek)
}

pub(super) fn sign_request(key: &PKey<Private>, message: &[u8]) -> Result<Vec<u8>, Error> {
    let ec = key.ec_key()?;
    let signature = EcdsaSig::sign(&sha256(message), &ec)?;
    let mut bytes = signature.r().to_vec_padded(32)?;
    bytes.extend_from_slice(&signature.s().to_vec_padded(32)?);
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_p256_wrap_tampering_and_wrong_keys() {
        let recipient = keypair().unwrap();
        let encoded = String::from_utf8(recipient.public_key_to_pem().unwrap()).unwrap();
        let key = public_key(&encoded).unwrap();
        let dek = [0x6b; KEY_LEN];
        let (ephemeral, mut wrapped) = wrap(&key, &dek).unwrap();
        let ephemeral = public_key(&ephemeral).unwrap();
        assert_eq!(*unwrap(&recipient, &ephemeral, &wrapped).unwrap(), dek);
        assert!(unwrap(&keypair().unwrap(), &ephemeral, &wrapped).is_err());
        wrapped[WRAPPED_LEN - 1] ^= 1;
        assert!(unwrap(&recipient, &ephemeral, &wrapped).is_err());
    }

    #[test]
    fn rejects_other_curves_and_rsa() {
        let group = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
        let other_curve = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let pem = String::from_utf8(other_curve.public_key_to_pem().unwrap()).unwrap();
        assert!(public_key(&pem).is_err());

        let rsa = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
        let pem = String::from_utf8(rsa.public_key_to_pem().unwrap()).unwrap();
        assert!(public_key(&pem).is_err());
    }

    #[test]
    fn es256_signature_uses_fixed_width_jose_encoding() {
        let key = keypair().unwrap();
        let message = b"protected.claims";
        let signature = sign_request(&key, message).unwrap();
        assert_eq!(signature.len(), 64);
        let (r, s) = signature.split_at(32);
        let signature = EcdsaSig::from_private_components(
            openssl::bn::BigNum::from_slice(r).unwrap(),
            openssl::bn::BigNum::from_slice(s).unwrap(),
        )
        .unwrap();
        assert!(
            signature
                .verify(&sha256(message), &key.ec_key().unwrap())
                .unwrap()
        );
    }
}
