use crate::error::{ApiError, ApiResult};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit},
};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::Path,
};

pub struct Crypto {
    cipher: ChaCha20Poly1305,
}

impl Crypto {
    pub fn load_or_create(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(path) {
            Ok(mut file) => {
                let mut key = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut key);
                file.write_all(&key)?;
                file.sync_all()?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        let mut key = Vec::new();
        fs::File::open(path)?.read_to_end(&mut key)?;
        if key.len() != 32 {
            return Err(
                "Invalid encryption key file; restore the original 32-byte key from backup".into(),
            );
        }
        Ok(Self {
            cipher: ChaCha20Poly1305::new_from_slice(&key).map_err(|_| "Invalid encryption key")?,
        })
    }

    pub fn encrypt(&self, plaintext: &str) -> ApiResult<String> {
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let encrypted = self
            .cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext.as_bytes())
            .map_err(|_| ApiError::internal())?;
        let mut output = nonce.to_vec();
        output.extend(encrypted);
        Ok(format!("v1:{}", hex::encode(output)))
    }

    pub fn decrypt(&self, ciphertext: &str) -> ApiResult<String> {
        let decoded = hex::decode(
            ciphertext
                .strip_prefix("v1:")
                .ok_or_else(ApiError::internal)?,
        )
        .map_err(|_| ApiError::internal())?;
        if decoded.len() < 28 {
            return Err(ApiError::internal());
        }
        let decrypted = self
            .cipher
            .decrypt(Nonce::from_slice(&decoded[..12]), &decoded[12..])
            .map_err(|_| ApiError::internal())?;
        String::from_utf8(decrypted).map_err(|_| ApiError::internal())
    }
}

pub fn random_token() -> String {
    let mut value = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut value);
    hex::encode(value)
}
pub fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn credentials_round_trip_with_distinct_ciphertexts() {
        let crypto = Crypto {
            cipher: ChaCha20Poly1305::new_from_slice(&[7u8; 32]).unwrap(),
        };
        let first = crypto.encrypt("test-password").unwrap();
        let second = crypto.encrypt("test-password").unwrap();
        assert_ne!(first, second);
        assert_eq!(crypto.decrypt(&first).unwrap(), "test-password");
        assert!(crypto.decrypt("v1:abcd").is_err());
    }
    #[test]
    fn tokens_are_random_and_hashed() {
        let first = random_token();
        assert_ne!(first, random_token());
        assert_ne!(first, token_hash(&first));
        assert_eq!(first.len(), 64);
    }
}
