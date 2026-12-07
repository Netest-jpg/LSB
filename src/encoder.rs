use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, common::getrandom},
};
use argon2::Argon2;
use image::DynamicImage;
use std::error::Error;
use std::io;
use std::path::{Path, PathBuf};

pub fn encode(
    image: DynamicImage,
    input: &Path,
    mut output: PathBuf,
) -> Result<(), Box<dyn Error>> {
    output.set_extension("png");

    let (width, height) = (image.width(), image.height()); // image's width and height
    let mut raw = image.to_rgb8().into_raw(); // raw bytes of image

    let message = std::fs::read(input)?;

    // password input
    let mut password_input = String::new();
    println!("Input password:");
    io::stdin().read_line(&mut password_input)?;
    let password = password_input.trim().as_bytes();

    // Generate salt
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt)?;

    // Generate Argon2 key (hashed password + salt)
    let mut key = [0u8; 32];
    Argon2::default().hash_password_into(password, &salt, &mut key)?;

    // create encryptor
    let cipher = Aes256Gcm::new_from_slice(&key)?;

    // generate nonce
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut nonce_bytes)?;
    let nonce = Nonce::try_from(nonce_bytes.as_slice())?;

    // Encrypt message
    let encrypted = cipher.encrypt(&nonce, message.as_ref())?;

    // define payload
    let mut payload = (encrypted.len() as u32).to_be_bytes().to_vec();
    payload.extend_from_slice(&salt);
    payload.extend_from_slice(&nonce_bytes);
    payload.extend_from_slice(&encrypted);

    // handle edge case for when payload is too large
    if raw.len() < payload.len() * 8 {
        return Err("Message is too big".into());
    }

    // LSB Steganography
    let mut i = 0;
    for byte in payload.iter() {
        for bit in 0..8 {
            let msg_bit = (byte >> (7 - bit)) & 1;
            // clear the least significant bit, then set it to the message bit
            raw[i] = (raw[i] & !1) | msg_bit;
            i += 1;
        }
    }

    // save image
    image::save_buffer(output, &raw, width, height, image::ColorType::Rgb8)?;
    Ok(())
}
