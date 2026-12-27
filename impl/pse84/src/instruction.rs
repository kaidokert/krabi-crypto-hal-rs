//! CRYPTO instruction FIFO. The PAC describes the port as a single DATA32 field.

#[repr(u8)]
pub(super) enum Resource {
    Block0 = 0,
    Block1 = 1,
    Key0 = 4,
    Load0 = 8,
    Store = 12,
}

pub(super) enum Instruction {
    Start(Resource),
    Move {
        destination: Resource,
        source: Resource,
    },
    Aes128,
    Clear,
}

bitfield::bitfield! {
    struct Word(u32);
    u8;
    _, set_opcode: 31, 24;
    _, set_size: 23, 16;
    _, set_destination: 15, 12;
    _, set_source: 3, 0;
}

impl Instruction {
    pub(super) fn encode(self) -> u32 {
        let mut word = Word(0);
        match self {
            Self::Start(fifo) => {
                word.set_opcode(0x70);
                word.set_source(fifo as u8);
            }
            Self::Move {
                destination,
                source,
            } => {
                word.set_opcode(0x40);
                word.set_size(16);
                word.set_destination(destination as u8);
                word.set_source(source as u8);
            }
            Self::Aes128 => word.set_opcode(0x50),
            Self::Clear => word.set_opcode(0x64),
        }
        word.0
    }
}

#[test]
fn aes_fifo_encoding() {
    use Resource::*;
    assert_eq!(Instruction::Start(Load0).encode(), 0x7000_0008);
    assert_eq!(Instruction::Start(Store).encode(), 0x7000_000c);
    for (destination, source, word) in [
        (Key0, Load0, 0x4010_4008),
        (Block0, Load0, 0x4010_0008),
        (Store, Block1, 0x4010_c001),
    ] {
        assert_eq!(
            Instruction::Move {
                destination,
                source
            }
            .encode(),
            word
        );
    }
    assert_eq!(Instruction::Aes128.encode(), 0x5000_0000);
    assert_eq!(Instruction::Clear.encode(), 0x6400_0000);
}
