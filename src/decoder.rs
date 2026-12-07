use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use argon2::Argon2;
use image::DynamicImage;
use std::error::Error;
use std::io;

pub fn decode(image: DynamicImage) -> Result<Vec<u8>, Box<dyn Error>> {
    let raw = image.to_rgb8().into_raw(); // get the raw bytes
    if raw.len() < 256 {
        return Err("Image is too small to contain a hidden message".into());
    }

    // ask for the password
    println!("Input the password:");
    let mut user_password_input = String::new();
    io::stdin().read_line(&mut user_password_input)?;
    let user_input = user_password_input.trim().as_bytes();

    // get the length of the encrypted message
    let mut length_bytes = [0u8; 4];
    for (chunk_idx, chunk) in raw[..32].as_chunks::<8>().0.iter().enumerate() {
        let mut byte = 0u8;
        for (bit_idx, &value) in chunk.iter().enumerate() {
            byte |= (value & 1) << (7 - bit_idx);
        }
        length_bytes[chunk_idx] = byte;
    }
    let length = u32::from_be_bytes(length_bytes) as usize;

    // cast before multiplying so a corrupt length can't overflow
    if length > (raw.len() - 256) / 8 {
        return Err("Image is truncated or contains no hidden message".into());
    }

    // decode salt
    let mut decoded_salt = [0u8; 16];
    for (chunk_idx, chunk) in raw[32..160].as_chunks::<8>().0.iter().enumerate() {
        let mut byte = 0u8;
        for (bit_idx, &value) in chunk.iter().enumerate() {
            byte |= (value & 1) << (7 - bit_idx);
        }
        decoded_salt[chunk_idx] = byte;
    }

    // generate argon2 key
    let mut decoding_key = [0u8; 32];
    Argon2::default().hash_password_into(user_input, &decoded_salt, &mut decoding_key)?;

    // create decryptor
    let decipher = Aes256Gcm::new_from_slice(&decoding_key)?;

    // decode nonce
    let mut decoded_nonce_bytes = [0u8; 12];
    for (chunk_idx, chunk) in raw[160..256].as_chunks::<8>().0.iter().enumerate() {
        let mut byte = 0u8;
        for (bit_idx, &value) in chunk.iter().enumerate() {
            byte |= (value & 1) << (7 - bit_idx);
        }
        decoded_nonce_bytes[chunk_idx] = byte;
    }
    let decoded_nonce = Nonce::try_from(decoded_nonce_bytes.as_slice())?;

    // decode encrypted message
    let mut encrypted_bytes: Vec<u8> = Vec::with_capacity(length);
    for chunk in raw[256..(256 + length * 8)].as_chunks::<8>().0 {
        let mut byte = 0u8;
        for (bit_idx, &value) in chunk.iter().enumerate() {
            byte |= (value & 1) << (7 - bit_idx);
        }
        encrypted_bytes.push(byte);
    }

    // decrypt encrypted message
    let decrypted = decipher
        .decrypt(&decoded_nonce, encrypted_bytes.as_ref())
        .map_err(|_| "Decryption failed: incorrect password or corrupted payload")?;
    Ok(decrypted)
}
