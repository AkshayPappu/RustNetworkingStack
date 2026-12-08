//! Userspace IPv4, ICMP, UDP, and TCP.
//!
//! Nothing in this crate talks to Windows. [`phy::PacketIo`] is the wire:
//! tests use an in-memory pipe, and the daemon uses a queue in front of Wintun.
//!
//! Read in this order: [`checksum`], [`ipv4`], [`icmp`], [`udp`], [`tcp`], [`stack`].

pub mod checksum;
pub mod icmp;
pub mod ipv4;
pub mod phy;
pub mod stack;
pub mod tcp;
pub mod udp;

pub use phy::{ChannelPhy, PacketIo, QueuePhy};
pub use stack::{IcmpReply, Recv, Stack, StackConfig, StackError, StackEvent, UdpDatagram};
