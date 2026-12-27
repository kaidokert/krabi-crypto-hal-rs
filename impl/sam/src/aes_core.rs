//! Register-level AES-128 for SAM D5x/E5x: GCM with software GHASH, and the
//! bare ECB core.
//!
//! Every operation ends with a software reset, which clears the key, hash
//! subkey, counter and data registers.

use atsamd_hal::pac::{Aes, aes::ctrla::Keysizeselect};
use zeroize::{Zeroize, Zeroizing};

const SPIN_LIMIT: usize = 100_000;

/// The peripheral did not finish a block or a reset in time.
#[derive(Debug)]
pub(crate) struct Stalled;

/// Why an operation failed.
#[derive(Debug)]
pub(crate) enum Failure {
    /// A block timed out, but the closing reset cleared the key registers.
    Stalled,
    /// The closing reset timed out, so the key registers may still hold the key.
    ResetStalled,
}

/// AES-128-GCM with a 96-bit IV on the peripheral, returning the tag. `data`
/// is zeroed on failure.
pub(crate) fn gcm(
    aes: &Aes,
    countermeasure_seed: u32,
    key: &[u8; 16],
    iv: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
    encrypt: bool,
) -> Result<[u8; 16], Failure> {
    let result = gcm_inner(aes, countermeasure_seed, key, iv, aad, data, encrypt);
    finish(aes, result, data)
}

fn gcm_inner(
    aes: &Aes,
    countermeasure_seed: u32,
    key: &[u8; 16],
    iv: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
    encrypt: bool,
) -> Result<[u8; 16], Stalled> {
    let hashkey = generate_hashkey(aes, key, countermeasure_seed)?;

    aes.ctrla().modify(|_, w| w.enable().clear_bit());
    aes.ctrla().write(|w| {
        w.aesmode()
            .gcm()
            .cipher()
            .bit(encrypt)
            .keysize()
            .variant(Keysizeselect::_128bit)
            .enable()
            .set_bit()
    });
    write_key(aes, key);
    for (index, word) in hashkey.iter().enumerate() {
        aes.hashkey(index).write(|w| unsafe { w.bits(*word) });
    }

    let ghash = if encrypt {
        process_payload(aes, iv, data)?;
        compute_ghash(&hashkey, aad, data)
    } else {
        let ghash = compute_ghash(&hashkey, aad, data);
        process_payload(aes, iv, data)?;
        ghash
    };
    generate_tag(aes, iv, ghash)
}

/// Encrypt `blocks` in ECB mode, the bare AES-128 core, under one key load.
/// `blocks` is zeroed on failure.
pub(crate) fn ecb(
    aes: &Aes,
    countermeasure_seed: u32,
    key: &[u8; 16],
    blocks: &mut [[u8; 16]],
) -> Result<(), Failure> {
    let result = (|| {
        load_ecb(aes, key, countermeasure_seed)?;
        for block in blocks.iter_mut() {
            run_block(aes, block)?;
            *block = *read_data(aes);
        }
        Ok(())
    })();
    finish(aes, result, blocks.as_flattened_mut())
}

/// Reset the peripheral after an operation, zeroing `data` unless both the
/// operation and the reset succeeded.
fn finish<T>(aes: &Aes, result: Result<T, Stalled>, data: &mut [u8]) -> Result<T, Failure> {
    let reset = reset(aes);
    if result.is_err() || reset.is_err() {
        data.zeroize();
    }
    match (reset, result) {
        (Err(Stalled), _) => Err(Failure::ResetStalled),
        (Ok(()), Err(Stalled)) => Err(Failure::Stalled),
        (Ok(()), Ok(value)) => Ok(value),
    }
}

fn generate_hashkey(
    aes: &Aes,
    key: &[u8; 16],
    countermeasure_seed: u32,
) -> Result<Zeroizing<[u32; 4]>, Stalled> {
    load_ecb(aes, key, countermeasure_seed)?;
    run_block(aes, &[0; 16])?;
    let mut hashkey = Zeroizing::new([0u32; 4]);
    for (index, word) in hashkey.iter_mut().enumerate() {
        *word = aes.hashkey(index).read().bits();
    }
    Ok(hashkey)
}

fn load_ecb(aes: &Aes, key: &[u8; 16], countermeasure_seed: u32) -> Result<(), Stalled> {
    reset(aes)?;
    aes.ctrla().write(|w| {
        w.aesmode()
            .ecb()
            .cipher()
            .enc()
            .keysize()
            .variant(Keysizeselect::_128bit)
            .enable()
            .set_bit()
    });
    // CTYPE's reset value keeps all four countermeasures enabled. They become
    // effective only after RANDSEED is written.
    aes.randseed()
        .write(|w| unsafe { w.bits(countermeasure_seed) });
    aes.ciplen().write(|w| unsafe { w.bits(0) });
    write_key(aes, key);
    Ok(())
}

fn run_block(aes: &Aes, block: &[u8; 16]) -> Result<(), Stalled> {
    write_data(aes, block);
    clear_enccmp(aes);
    aes.ctrlb().write(|w| w.start().set_bit());
    wait_enccmp(aes)
}

fn process_payload(aes: &Aes, iv: &[u8; 12], data: &mut [u8]) -> Result<(), Stalled> {
    aes.ciplen().write(|w| unsafe { w.bits(data.len() as u32) });
    let mut counter = [0u8; 16];
    counter[..12].copy_from_slice(iv);
    counter[15] = 2;
    write_iv(aes, &counter);
    aes.ctrlb().write(|w| w.newmsg().set_bit());
    aes.ctrlb().modify(|_, w| w.gfmul().clear_bit());

    let block_count = data.len().div_ceil(16);
    let mut block = Zeroizing::new([0u8; 16]);
    for (block_index, chunk) in data.chunks_mut(16).enumerate() {
        block.fill(0);
        block[..chunk.len()].copy_from_slice(chunk);
        if block_index + 1 == block_count {
            aes.ctrlb().modify(|_, w| w.eom().set_bit());
        }
        write_data(aes, &block);
        clear_enccmp(aes);
        aes.ctrlb().modify(|_, w| w.start().set_bit());
        wait_enccmp(aes)?;
        let output = read_data(aes);
        chunk.copy_from_slice(&output[..chunk.len()]);
    }
    Ok(())
}

fn compute_ghash(hashkey: &[u32; 4], aad: &[u8], data: &[u8]) -> Zeroizing<[u32; 4]> {
    let mut hashkey_bytes = Zeroizing::new([0u8; 16]);
    for (index, word) in hashkey.iter().enumerate() {
        hashkey_bytes[index * 4..][..4].copy_from_slice(&word.to_le_bytes());
    }
    let hashkey = Zeroizing::new(u128::from_be_bytes(*hashkey_bytes));
    let mut accumulator = Zeroizing::new(0u128);
    let mut block = Zeroizing::new([0u8; 16]);
    for input in [aad, data] {
        for chunk in input.chunks(16) {
            block.fill(0);
            block[..chunk.len()].copy_from_slice(chunk);
            *accumulator = multiply_ghash(*accumulator ^ u128::from_be_bytes(*block), *hashkey);
        }
    }
    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    lengths[8..].copy_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    *accumulator = multiply_ghash(*accumulator ^ u128::from_be_bytes(lengths), *hashkey);
    let bytes = Zeroizing::new(accumulator.to_be_bytes());
    let mut result = Zeroizing::new([0u32; 4]);
    for (index, word) in result.iter_mut().enumerate() {
        *word = u32::from_le_bytes(bytes[index * 4..][..4].try_into().unwrap());
    }
    result
}

fn generate_tag(aes: &Aes, iv: &[u8; 12], ghash: Zeroizing<[u32; 4]>) -> Result<[u8; 16], Stalled> {
    aes.ctrla().modify(|_, w| w.enable().clear_bit());
    aes.ctrla().modify(|_, w| w.aesmode().counter());
    aes.ctrla().modify(|_, w| w.enable().set_bit());

    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(iv);
    j0[15] = 1;
    write_iv(aes, &j0);
    for word in ghash.iter() {
        aes.indata().write(|w| unsafe { w.bits(*word) });
    }
    clear_enccmp(aes);
    aes.ctrlb()
        .write(|w| w.newmsg().set_bit().start().set_bit());
    wait_enccmp(aes)?;
    Ok(*read_data(aes))
}

fn reset(aes: &Aes) -> Result<(), Stalled> {
    aes.ctrla().write(|w| w.swrst().set_bit());
    spin(|| aes.ctrla().read().swrst().bit_is_clear())
}

fn write_key(aes: &Aes, key: &[u8; 16]) {
    write_words(
        |index, word| aes.keyword(index).write(|w| unsafe { w.bits(word) }),
        key,
    );
}

fn write_iv(aes: &Aes, iv: &[u8; 16]) {
    write_words(
        |index, word| aes.intvectv(index).write(|w| unsafe { w.bits(word) }),
        iv,
    );
}

fn write_data(aes: &Aes, bytes: &[u8; 16]) {
    for chunk in bytes.as_chunks::<4>().0 {
        aes.indata()
            .write(|w| unsafe { w.bits(u32::from_le_bytes(*chunk)) });
    }
}

fn read_data(aes: &Aes) -> Zeroizing<[u8; 16]> {
    let mut output = Zeroizing::new([0u8; 16]);
    for chunk in output.as_chunks_mut::<4>().0 {
        *chunk = aes.indata().read().bits().to_le_bytes();
    }
    output
}

fn multiply_ghash(x: u128, hashkey: u128) -> u128 {
    let mut v = hashkey;
    let mut product = 0u128;
    for bit in 0..128 {
        let selected = 0u128.wrapping_sub((x >> (127 - bit)) & 1);
        product ^= v & selected;
        let reduce = 0u128.wrapping_sub(v & 1) & (0xe1u128 << 120);
        v = (v >> 1) ^ reduce;
    }
    product
}

fn write_words(mut write: impl FnMut(usize, u32), bytes: &[u8; 16]) {
    for (index, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        write(index, u32::from_le_bytes(*chunk));
    }
}

fn clear_enccmp(aes: &Aes) {
    aes.intflag().write(|w| w.enccmp().set_bit());
}

fn wait_enccmp(aes: &Aes) -> Result<(), Stalled> {
    spin(|| aes.intflag().read().enccmp().bit_is_set())
}

fn spin(mut done: impl FnMut() -> bool) -> Result<(), Stalled> {
    if (0..SPIN_LIMIT).any(|_| done()) {
        Ok(())
    } else {
        Err(Stalled)
    }
}
