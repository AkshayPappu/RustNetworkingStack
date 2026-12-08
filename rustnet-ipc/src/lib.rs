//! Frames on `\\.\pipe\rustnet`.
//!
//! A frame is a little-endian `u32` length followed by a body. The body starts
//! with a `u8` tag. Multi-byte integers in the body are little-endian. IPv4
//! addresses are four octets in network order.

mod proto;

pub use proto::{ClientMsg, ServerMsg, PIPE_NAME};

#[cfg(windows)]
mod pipe;
#[cfg(windows)]
pub use pipe::{accept, connect, PipeEnd};
