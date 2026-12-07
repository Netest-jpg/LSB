use image::ImageReader;
use std::{
    error::Error,
    path::{Path, PathBuf},
};
mod decoder;
mod encoder;
fn main() -> Result<(), Box<dyn Error>> {
    //  encoding part
    let image = ImageReader::open("Saturn.png")?.decode()?;
    let input = Path::new("message.txt");
    let output = PathBuf::from("out");
    encoder::encode(image, input, output)?;

    // decoding part
    let altered = ImageReader::open("out.png")?.decode()?;
    let message_bytes = decoder::decode(altered)?;
    let message = String::from_utf8(message_bytes)?;
    println!("Message:");
    println!("{}", message);
    Ok(())
}
