//! The wire underneath the stack.
//!
//! [`PacketIo::send`] transmits one finished IPv4 packet.
//! [`PacketIo::try_recv`] returns one packet, or `None` when the wire is idle.
//! The daemon's queue and the test pipe are the two implementations.

use std::collections::VecDeque;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};

use crate::stack::StackError;

pub trait PacketIo {
    fn send(&mut self, packet: &[u8]) -> Result<(), StackError>;
    fn try_recv(&mut self) -> Result<Option<Vec<u8>>, StackError>;
}

/// In-memory pipe. [`ChannelPhy::pair`] links a stack to a peer, or two stacks together.
pub struct ChannelPhy {
    tx: Sender<Vec<u8>>,
    rx: Receiver<Vec<u8>>,
}

impl ChannelPhy {
    pub fn pair() -> (Self, Self) {
        let (a_tx, b_rx) = mpsc::channel();
        let (b_tx, a_rx) = mpsc::channel();
        (
            Self { tx: a_tx, rx: a_rx },
            Self { tx: b_tx, rx: b_rx },
        )
    }
}

impl PacketIo for ChannelPhy {
    fn send(&mut self, packet: &[u8]) -> Result<(), StackError> {
        self.tx
            .send(packet.to_vec())
            .map_err(|_| StackError::Io("phy closed".into()))
    }

    fn try_recv(&mut self) -> Result<Option<Vec<u8>>, StackError> {
        match self.rx.try_recv() {
            Ok(packet) => Ok(Some(packet)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(StackError::Io("phy closed".into())),
        }
    }
}

/// Single-threaded queue. The daemon pushes packets the NIC thread received
/// and pops packets the stack wants Windows to transmit.
#[derive(Default)]
pub struct QueuePhy {
    inbound: VecDeque<Vec<u8>>,
    outbound: VecDeque<Vec<u8>>,
}

impl QueuePhy {
    pub fn push_inbound(&mut self, packet: Vec<u8>) {
        self.inbound.push_back(packet);
    }

    pub fn pop_outbound(&mut self) -> Option<Vec<u8>> {
        self.outbound.pop_front()
    }
}

impl PacketIo for QueuePhy {
    fn send(&mut self, packet: &[u8]) -> Result<(), StackError> {
        self.outbound.push_back(packet.to_vec());
        Ok(())
    }

    fn try_recv(&mut self) -> Result<Option<Vec<u8>>, StackError> {
        Ok(self.inbound.pop_front())
    }
}
