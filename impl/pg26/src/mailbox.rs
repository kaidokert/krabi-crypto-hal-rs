use crate::{Hardware, Pg26Error};
use core::sync::atomic::{Ordering, compiler_fence};
use silabs_metapac::SEMAILBOX_S_HOST as SE;
use zeroize::Zeroize;

// The PAC describes the mailbox. The SE firmware defines the response
// code in RX_HEADER, command words, key specifications and DMA format.
const RESPONSE_MASK: u32 = 0x000f_0000;
const WAIT_LIMIT: usize = 8_000_000;

const REALIGN: u32 = 0x2000_0000;
const STOP: usize = 1;

const SHA256: u32 = 0x0000_0400;
const HASH: u32 = 0x0300_0000 | SHA256;
const HASH_UPDATE: u32 = 0x0301_0000 | SHA256;
const HMAC: u32 = 0x0302_0000 | SHA256;
const HASH_FINISH: u32 = 0x0303_0000 | SHA256;
const AES_GCM_ENCRYPT: u32 = 0x0402_0000;
const AES_GCM_DECRYPT: u32 = 0x0403_0000 | (16 << 8);
const TRNG: u32 = 0x0700_0000;
const CREATE_KEY: u32 = 0x0200_0000;
const READ_PUBLIC_KEY: u32 = 0x0201_0000;
const ECDH: u32 = 0x0e00_0000;

const AES128_PLAINTEXT: u32 = 16;
const P256_PRIVATE_WRAPPED_LOCKED: u32 = 0x8900_401f;
const RAW_64_PLAINTEXT: u32 = 64;

const DEFAULT_AUTH: [u8; 8] = [0; 8];

#[repr(C)]
struct Descriptor {
    data: *mut u8,
    next: *mut Descriptor,
    length: u32,
}

impl Descriptor {
    fn input(data: &[u8]) -> Self {
        Self {
            data: data.as_ptr().cast_mut(),
            next: STOP as *mut Self,
            length: data.len() as u32 | REALIGN,
        }
    }

    // In-place GCM uses two independent DMA descriptors derived from
    // one exclusive pointer. Each chain gets its own next field.
    fn in_place(data: &mut [u8]) -> (Self, Self) {
        let output = Self::output(data);
        let input = Self { ..output };
        (input, output)
    }

    fn output(data: &mut [u8]) -> Self {
        Self {
            data: data.as_mut_ptr(),
            next: STOP as *mut Self,
            length: data.len() as u32 | REALIGN,
        }
    }
}

const _: () = assert!(core::mem::size_of::<Descriptor>() == 12);
const _: () = assert!(core::mem::align_of::<Descriptor>() == 4);

fn chain(descriptors: &mut [Descriptor]) -> *mut Descriptor {
    if descriptors.is_empty() {
        return core::ptr::null_mut();
    }
    for index in 0..descriptors.len() - 1 {
        let next = &mut descriptors[index + 1] as *mut Descriptor;
        descriptors[index].next = next;
    }
    descriptors.as_mut_ptr()
}

fn execute(
    command: u32,
    inputs: &mut [Descriptor],
    outputs: &mut [Descriptor],
    parameters: &[u32],
) -> Result<(), Pg26Error> {
    if parameters.len() > 5 {
        return Err(Pg26Error::InvalidLength);
    }
    let input = chain(inputs);
    let output = chain(outputs);
    // The SE is a DMA observer across a Normal-memory/Device-memory boundary.
    // Compiler fences preserve Rust ordering; DMB orders the actual bus access.
    compiler_fence(Ordering::Release);
    cortex_m::asm::dmb();

    for _ in 0..WAIT_LIMIT {
        let status = SE.tx_status().read();
        if status.txerror() {
            return Err(Pg26Error::MailboxProtocol);
        }
        if status.txint() {
            // The header counts itself, the command and both descriptor heads.
            SE.tx_header()
                .write(|w| w.set_txheader(4 * (4 + parameters.len() as u32)));
            for word in [command, input as u32, output as u32]
                .iter()
                .chain(parameters)
            {
                SE.fifo().write(|w| w.set_fifo(*word));
            }
            for _ in 0..WAIT_LIMIT {
                let status = SE.rx_status().read();
                if status.rxerror() {
                    active_command_reset();
                }
                if status.rxint() {
                    let response = SE.rx_header().read().rxheader();
                    // Do not consume DMA output before the completed Device
                    // response is globally ordered against Normal SRAM writes.
                    cortex_m::asm::dmb();
                    compiler_fence(Ordering::Acquire);
                    return decode_response(response & RESPONSE_MASK);
                }
            }
            active_command_reset();
        }
    }
    Err(Pg26Error::Timeout)
}

/// Once submitted, a command may still own stack-backed DMA descriptors. The
/// mailbox has no documented cancellation operation, so returning would make
/// those pointers dangle. A system reset is the only safe bounded recovery.
fn active_command_reset() -> ! {
    cortex_m::peripheral::SCB::sys_reset()
}

fn decode_response(response: u32) -> Result<(), Pg26Error> {
    match response {
        0 => Ok(()),
        0x0001_0000 => Err(Pg26Error::InvalidCommand),
        0x0002_0000 => Err(Pg26Error::Authorization),
        0x0003_0000 => Err(Pg26Error::Authentication),
        0x0004_0000 => Err(Pg26Error::Bus),
        0x0005_0000 => Err(Pg26Error::Internal),
        0x0006_0000 => Err(Pg26Error::Crypto),
        0x0007_0000 => Err(Pg26Error::InvalidParameter),
        0x000b_0000 => Err(Pg26Error::NotInitialized),
        0x000f_0000 => Err(Pg26Error::Aborted),
        code => Err(Pg26Error::UnknownResponse(code)),
    }
}

impl Hardware {
    // The RNG layer supplies whole words, including the final partial request.
    pub(super) fn random(&mut self, output: &mut [u8]) -> Result<(), Pg26Error> {
        if output.is_empty() || !output.len().is_multiple_of(4) {
            return Err(Pg26Error::InvalidLength);
        }
        let mut outputs = [Descriptor::output(output)];
        execute(TRNG, &mut [], &mut outputs, &[output.len() as u32])
    }

    pub(super) fn sha256(
        &mut self,
        message: &[u8],
        output: &mut [u8; 32],
    ) -> Result<(), Pg26Error> {
        let mut inputs = [Descriptor::input(message)];
        let mut outputs = [Descriptor::output(output)];
        execute(HASH, &mut inputs, &mut outputs, &[message.len() as u32])
    }

    pub(super) fn sha256_update(
        &mut self,
        state: &mut [u8; 32],
        blocks: &[u8],
    ) -> Result<(), Pg26Error> {
        if blocks.is_empty() || !blocks.len().is_multiple_of(64) {
            return Err(Pg26Error::InvalidLength);
        }
        let state_in = *state;
        let mut inputs = [Descriptor::input(&state_in), Descriptor::input(blocks)];
        let mut outputs = [Descriptor::output(state)];
        execute(
            HASH_UPDATE,
            &mut inputs,
            &mut outputs,
            &[blocks.len() as u32],
        )
    }

    pub(super) fn sha256_finish(
        &mut self,
        state: &[u8; 32],
        tail: &[u8],
        total: u32,
        output: &mut [u8; 32],
    ) -> Result<(), Pg26Error> {
        if tail.len() >= 64 {
            return Err(Pg26Error::InvalidLength);
        }
        let mut inputs = [Descriptor::input(state), Descriptor::input(tail)];
        let mut outputs = [Descriptor::output(output)];
        execute(
            HASH_FINISH,
            &mut inputs,
            &mut outputs,
            &[tail.len() as u32, total],
        )
    }

    pub(super) fn hmac_sha256_parts(
        &mut self,
        key: &[u8],
        parts: &[&[u8]],
        output: &mut [u8; 32],
    ) -> Result<(), Pg26Error> {
        if key.is_empty() || key.len() > 0x7fff || parts.len() > 3 {
            return Err(Pg26Error::InvalidLength);
        }
        let message_len = parts
            .iter()
            .try_fold(0usize, |total, part| total.checked_add(part.len()))
            .ok_or(Pg26Error::InvalidLength)?;
        let mut outputs = [Descriptor::output(output)];
        let parameters = [key.len() as u32, message_len as u32];
        // The SE manager marks the end of each logical field with REALIGN.
        // Keep the plaintext authorization and message slots even when empty.
        // Skip empty fragments *inside* the message so only its last link realigns.
        let mut inputs = [
            Descriptor::input(&[]),
            Descriptor::input(key),
            Descriptor::input(&[]),
            Descriptor::input(&[]),
            Descriptor::input(&[]),
        ];
        let mut count = 0;
        for part in parts.iter().filter(|part| !part.is_empty()) {
            inputs[2 + count] = Descriptor::input(part);
            count += 1;
        }
        let used = 2 + count.max(1);
        for fragment in &mut inputs[2..used - 1] {
            fragment.length &= !REALIGN;
        }
        execute(HMAC, &mut inputs[..used], &mut outputs, &parameters)
    }

    pub(super) fn gcm_encrypt(
        &mut self,
        key: &[u8; 16],
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8; 16],
    ) -> Result<(), Pg26Error> {
        let data_len = data.len();
        let (input, output) = Descriptor::in_place(data);
        let mut inputs = [
            Descriptor::input(&[]),
            Descriptor::input(key),
            Descriptor::input(nonce),
            Descriptor::input(aad),
            input,
        ];
        let mut outputs = [output, Descriptor::output(tag)];
        execute(
            AES_GCM_ENCRYPT,
            &mut inputs,
            &mut outputs,
            &[AES128_PLAINTEXT, aad.len() as u32, data_len as u32],
        )
    }

    pub(super) fn gcm_decrypt(
        &mut self,
        key: &[u8; 16],
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), Pg26Error> {
        let data_len = data.len();
        let (input, output) = Descriptor::in_place(data);
        let mut inputs = [
            Descriptor::input(&[]),
            Descriptor::input(key),
            Descriptor::input(nonce),
            Descriptor::input(aad),
            input,
            Descriptor::input(tag),
        ];
        let mut outputs = [output];
        execute(
            AES_GCM_DECRYPT,
            &mut inputs,
            &mut outputs,
            &[AES128_PLAINTEXT, aad.len() as u32, data_len as u32],
        )
    }

    pub(super) fn generate_p256_wrapped(&mut self, output: &mut [u8; 60]) -> Result<(), Pg26Error> {
        let mut inputs = [Descriptor::input(&DEFAULT_AUTH)];
        let mut outputs = [Descriptor::output(output)];
        execute(
            CREATE_KEY,
            &mut inputs,
            &mut outputs,
            &[P256_PRIVATE_WRAPPED_LOCKED],
        )
    }

    pub(super) fn p256_public(
        &mut self,
        wrapped: &[u8; 60],
        output: &mut [u8; 64],
    ) -> Result<(), Pg26Error> {
        let mut inputs = [Descriptor::input(&DEFAULT_AUTH), Descriptor::input(wrapped)];
        let mut outputs = [Descriptor::output(output)];
        execute(
            READ_PUBLIC_KEY,
            &mut inputs,
            &mut outputs,
            &[P256_PRIVATE_WRAPPED_LOCKED],
        )
    }

    pub(super) fn p256_ecdh(
        &mut self,
        wrapped: &[u8; 60],
        peer: &[u8; 64],
        output: &mut [u8; 64],
    ) -> Result<(), Pg26Error> {
        let mut inputs = [
            Descriptor::input(&DEFAULT_AUTH),
            Descriptor::input(wrapped),
            Descriptor::input(peer),
        ];
        let mut outputs = [Descriptor::output(output)];
        execute(
            ECDH,
            &mut inputs,
            &mut outputs,
            &[P256_PRIVATE_WRAPPED_LOCKED, RAW_64_PLAINTEXT],
        )
    }

    pub(super) fn probe(&mut self) -> Result<(), Pg26Error> {
        let mut digest = [0u8; 32];
        let result = self.sha256(b"", &mut digest);
        digest.zeroize();
        result
    }
}
