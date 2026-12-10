//! A minimal TCP endpoint (RFC 9293).
//!
//! Enough machinery to open a connection, carry an HTTP/1.0 request, and close:
//! handshake, cumulative ACK, a small out-of-order buffer, retransmission with
//! exponential backoff, and FIN. MSS is the only option. There is no window
//! scale, SACK, or congestion control.

use std::collections::VecDeque;
use std::net::IpAddr;

use crate::checksum::transport_checksum;
use crate::ipv4::PROTO_TCP;
use crate::stack::StackError;

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;

/// `a` is before `b` in TCP sequence space (half the number line).
pub fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

pub fn seq_le(a: u32, b: u32) -> bool {
    a == b || seq_lt(a, b)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpSegment {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub mss: Option<u16>,
    pub payload: Vec<u8>,
}

impl TcpSegment {
    pub fn seq_len(&self) -> u32 {
        let mut n = self.payload.len() as u32;
        if self.flags & SYN != 0 {
            n += 1;
        }
        if self.flags & FIN != 0 {
            n += 1;
        }
        n
    }
}

pub fn parse(segment: &[u8], src: impl Into<IpAddr>, dst: impl Into<IpAddr>) -> Result<TcpSegment, StackError> {
    let src = src.into();
    let dst = dst.into();
    if segment.len() < 20 {
        return Err(StackError::Truncated);
    }
    let data_off = ((segment[12] >> 4) as usize) * 4;
    if data_off < 20 || data_off > segment.len() {
        return Err(StackError::BadHeader);
    }
    if transport_checksum(src, dst, PROTO_TCP, segment) != 0 {
        return Err(StackError::BadChecksum);
    }
    let mut mss = None;
    let mut i = 20;
    while i < data_off {
        match segment[i] {
            0 => break,
            1 => i += 1,
            kind => {
                if i + 1 >= data_off {
                    break;
                }
                let len = segment[i + 1] as usize;
                if len < 2 || i + len > data_off {
                    break;
                }
                if kind == 2 && len == 4 {
                    mss = Some(u16::from_be_bytes([segment[i + 2], segment[i + 3]]));
                }
                i += len;
            }
        }
    }
    Ok(TcpSegment {
        src_port: u16::from_be_bytes([segment[0], segment[1]]),
        dst_port: u16::from_be_bytes([segment[2], segment[3]]),
        seq: u32::from_be_bytes(segment[4..8].try_into().unwrap()),
        ack: u32::from_be_bytes(segment[8..12].try_into().unwrap()),
        flags: segment[13],
        window: u16::from_be_bytes([segment[14], segment[15]]),
        mss,
        payload: segment[data_off..].to_vec(),
    })
}

pub fn build(
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    mss: Option<u16>,
    payload: &[u8],
    src: impl Into<IpAddr>,
    dst: impl Into<IpAddr>,
) -> Vec<u8> {
    let src = src.into();
    let dst = dst.into();
    let option_len = if mss.is_some() { 4 } else { 0 };
    let header_len = 20 + option_len;
    let mut buf = vec![0u8; header_len + payload.len()];
    buf[0..2].copy_from_slice(&src_port.to_be_bytes());
    buf[2..4].copy_from_slice(&dst_port.to_be_bytes());
    buf[4..8].copy_from_slice(&seq.to_be_bytes());
    buf[8..12].copy_from_slice(&ack.to_be_bytes());
    buf[12] = ((header_len / 4) as u8) << 4;
    buf[13] = flags;
    buf[14..16].copy_from_slice(&window.to_be_bytes());
    if let Some(mss) = mss {
        buf[20] = 2;
        buf[21] = 4;
        buf[22..24].copy_from_slice(&mss.to_be_bytes());
    }
    buf[header_len..].copy_from_slice(payload);
    let sum = transport_checksum(src, dst, PROTO_TCP, &buf);
    buf[16..18].copy_from_slice(&sum.to_be_bytes());
    buf
}

#[derive(Clone)]
struct Sent {
    seq: u32,
    data: Vec<u8>,
    syn: bool,
    fin: bool,
}

struct OooSeg {
    seq: u32,
    data: Vec<u8>,
    fin: bool,
}

/// What the stack should transmit. Ports and IP addresses live on the TCB.
#[derive(Debug, Clone)]
pub struct OutSeg {
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub mss: Option<u16>,
    pub payload: Vec<u8>,
}

pub struct Tcb {
    pub state: TcpState,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub listener_id: Option<u64>,
    pub iss: u32,
    snd_una: u32,
    snd_nxt: u32,
    snd_wnd: u16,
    our_mss: u16,
    snd_mss: u16,
    rcv_nxt: u32,
    recv_cap: usize,
    got_syn: bool,
    send_buf: VecDeque<u8>,
    recv_buf: VecDeque<u8>,
    unacked: VecDeque<Sent>,
    ooo: Vec<OooSeg>,
    need_ack: bool,
    resend_syn: bool,
    app_closed: bool,
    fin_sent: bool,
    our_fin_acked: bool,
    pub fin_received: bool,
    pub eof_delivered: bool,
    pub established_flag: bool,
    pub fully_closed: bool,
    pub reset_reason: Option<String>,
    /// Set when the peer sent the RST. We do not answer those with another RST.
    pub remote_reset: bool,
    retransmit_at: Option<u64>,
    retries: u32,
    max_retries: u32,
    rto: u64,
    rto_init: u64,
    timewait_ms: u64,
    timewait_deadline: Option<u64>,
    now: u64,
}

pub struct OpenParams {
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub listener_id: Option<u64>,
    pub iss: u32,
    pub our_mss: u16,
    pub recv_cap: usize,
    pub rto_ms: u64,
    pub max_retries: u32,
    pub timewait_ms: u64,
    pub now: u64,
}

impl Tcb {
    pub fn active(p: OpenParams) -> (Self, OutSeg) {
        let mut tcb = Self::blank(p, false);
        tcb.state = TcpState::SynSent;
        tcb.snd_una = tcb.iss;
        tcb.snd_nxt = tcb.iss.wrapping_add(1);
        tcb.arm(tcb.now);
        let sent = Sent {
            seq: tcb.iss,
            data: Vec::new(),
            syn: true,
            fin: false,
        };
        let out = tcb.to_out(&sent);
        tcb.unacked.push_back(sent);
        (tcb, out)
    }

    pub fn passive(p: OpenParams, syn: &TcpSegment) -> (Self, OutSeg) {
        let mut tcb = Self::blank(p, true);
        tcb.state = TcpState::SynReceived;
        tcb.got_syn = true;
        tcb.rcv_nxt = syn.seq.wrapping_add(1);
        tcb.snd_wnd = syn.window;
        if let Some(mss) = syn.mss {
            tcb.snd_mss = mss.min(tcb.our_mss).max(1);
        }
        tcb.snd_una = tcb.iss;
        tcb.snd_nxt = tcb.iss.wrapping_add(1);
        tcb.arm(tcb.now);
        let sent = Sent {
            seq: tcb.iss,
            data: Vec::new(),
            syn: true,
            fin: false,
        };
        let out = tcb.to_out(&sent);
        tcb.unacked.push_back(sent);
        (tcb, out)
    }

    fn blank(p: OpenParams, got_syn: bool) -> Self {
        Self {
            state: TcpState::Closed,
            local_port: p.local_port,
            remote_ip: p.remote_ip,
            remote_port: p.remote_port,
            listener_id: p.listener_id,
            iss: p.iss,
            snd_una: p.iss,
            snd_nxt: p.iss,
            snd_wnd: 0,
            our_mss: p.our_mss.max(1),
            snd_mss: p.our_mss.max(1),
            rcv_nxt: 0,
            recv_cap: p.recv_cap,
            got_syn,
            send_buf: VecDeque::new(),
            recv_buf: VecDeque::new(),
            unacked: VecDeque::new(),
            ooo: Vec::new(),
            need_ack: false,
            resend_syn: false,
            app_closed: false,
            fin_sent: false,
            our_fin_acked: false,
            fin_received: false,
            eof_delivered: false,
            established_flag: false,
            fully_closed: false,
            reset_reason: None,
            remote_reset: false,
            retransmit_at: None,
            retries: 0,
            max_retries: p.max_retries,
            rto: p.rto_ms.max(1),
            rto_init: p.rto_ms.max(1),
            timewait_ms: p.timewait_ms,
            timewait_deadline: None,
            now: p.now,
        }
    }

    pub fn enqueue(&mut self, data: &[u8]) -> Result<usize, StackError> {
        if self.reset_reason.is_some() || matches!(self.state, TcpState::Closed | TcpState::TimeWait | TcpState::Listen)
        {
            return Err(StackError::Closed);
        }
        if self.app_closed || self.fin_sent {
            return Err(StackError::Closed);
        }
        const CAP: usize = 256 * 1024;
        let room = CAP.saturating_sub(self.send_buf.len());
        if room == 0 {
            return Ok(0);
        }
        let n = room.min(data.len());
        self.send_buf.extend(data[..n].iter().copied());
        Ok(n)
    }

    pub fn close_graceful(&mut self) {
        self.app_closed = true;
    }

    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, StackError> {
        if let Some(reason) = &self.reset_reason {
            return Err(StackError::Reset(reason.clone()));
        }
        if !self.recv_buf.is_empty() {
            let n = buf.len().min(self.recv_buf.len());
            for slot in buf.iter_mut().take(n) {
                *slot = self.recv_buf.pop_front().unwrap();
            }
            self.need_ack = true;
            self.drain_ooo();
            return Ok(n);
        }
        if self.fin_received && !self.eof_delivered {
            self.eof_delivered = true;
            return Err(StackError::Eof);
        }
        if self.state == TcpState::Closed && self.fully_closed {
            return Err(StackError::Closed);
        }
        Ok(0)
    }

    /// `Ok(0)` from the stack means "nothing new". Eof is a distinct error so the
    /// caller can tell an idle socket from a finished read. `read` returns the
    /// byte count, or uses [`StackError::Eof`].
    pub fn input(&mut self, seg: &TcpSegment, now: u64) {
        self.now = now;
        if seg.flags & RST != 0 {
            self.on_rst(seg);
            return;
        }
        match self.state {
            TcpState::SynSent => self.in_syn_sent(seg),
            TcpState::SynReceived => self.in_syn_received(seg),
            TcpState::Established
            | TcpState::FinWait1
            | TcpState::FinWait2
            | TcpState::CloseWait
            | TcpState::Closing
            | TcpState::LastAck
            | TcpState::TimeWait => self.in_synchronized(seg),
            TcpState::Closed | TcpState::Listen => {}
        }
    }

    pub fn collect_output(&mut self, now: u64) -> Vec<OutSeg> {
        self.now = now;
        let mut out = Vec::new();
        if self.state == TcpState::TimeWait {
            if self.timewait_deadline.is_some_and(|dl| now >= dl) {
                self.state = TcpState::Closed;
                self.fully_closed = true;
            }
            if self.need_ack && self.state == TcpState::TimeWait {
                out.push(self.pure_ack());
                self.need_ack = false;
            }
            return out;
        }
        if matches!(self.state, TcpState::Closed | TcpState::Listen) {
            return out;
        }
        if self.retransmit_at.is_some_and(|at| now >= at) && !self.unacked.is_empty() {
            if self.retries >= self.max_retries {
                self.fail("retransmission timeout", false);
                return out;
            }
            self.retries += 1;
            let oldest = self.unacked.front().unwrap().clone();
            out.push(self.to_out(&oldest));
            self.rto = (self.rto.saturating_mul(2)).min(8_000);
            self.retransmit_at = Some(now.saturating_add(self.rto));
            self.need_ack = false;
            return out;
        }
        if self.resend_syn {
            self.resend_syn = false;
            if let Some(syn) = self.unacked.iter().find(|s| s.syn).cloned() {
                out.push(self.to_out(&syn));
                self.need_ack = false;
            }
        }
        if matches!(self.state, TcpState::Established | TcpState::CloseWait) {
            self.emit_data(&mut out);
        }
        self.maybe_fin(&mut out);
        if self.need_ack
            && matches!(
                self.state,
                TcpState::Established
                    | TcpState::FinWait1
                    | TcpState::FinWait2
                    | TcpState::CloseWait
                    | TcpState::Closing
                    | TcpState::LastAck
            )
        {
            out.push(self.pure_ack());
            self.need_ack = false;
        }
        out
    }

    fn in_syn_sent(&mut self, seg: &TcpSegment) {
        if seg.flags & ACK != 0 && !self.ack_in_flight(seg.ack) {
            // Unacceptable ACK. The stack sends a RST; we stay in SynSent
            // unless the peer answers that RST.
            self.resend_syn = false;
            return;
        }
        if seg.flags & SYN == 0 {
            return;
        }
        self.got_syn = true;
        self.rcv_nxt = seg.seq.wrapping_add(1);
        self.snd_wnd = seg.window;
        if let Some(mss) = seg.mss {
            self.snd_mss = mss.min(self.our_mss).max(1);
        }
        if seg.flags & ACK != 0 {
            self.apply_ack(seg.ack);
        }
        if self.snd_una == self.iss.wrapping_add(1) {
            self.state = TcpState::Established;
            self.established_flag = true;
            self.need_ack = true;
            self.accept_data(seg.seq.wrapping_add(1), &seg.payload, false);
        } else {
            self.state = TcpState::SynReceived;
            self.need_ack = true;
            self.resend_syn = true;
        }
    }

    fn in_syn_received(&mut self, seg: &TcpSegment) {
        if seg.flags & ACK == 0 {
            if seg.flags & SYN != 0 {
                self.resend_syn = true;
            }
            return;
        }
        if !self.ack_in_flight(seg.ack) && seg.ack != self.snd_una {
            return;
        }
        self.snd_wnd = seg.window;
        if seq_lt(self.snd_una, seg.ack) {
            self.apply_ack(seg.ack);
        }
        if self.state == TcpState::SynReceived && !self.unacked.iter().any(|s| s.syn) {
            self.state = TcpState::Established;
            self.established_flag = true;
        }
        if self.state == TcpState::Established {
            self.accept_data(seg.seq, &seg.payload, seg.flags & FIN != 0);
        }
    }

    fn in_synchronized(&mut self, seg: &TcpSegment) {
        if seg.flags & ACK == 0 {
            return;
        }
        if seq_lt(self.snd_nxt, seg.ack) {
            self.need_ack = true;
            return;
        }
        if !seq_lt(seg.ack, self.snd_una) {
            self.snd_wnd = seg.window;
            if seq_lt(self.snd_una, seg.ack) {
                self.apply_ack(seg.ack);
                self.on_fin_progress();
            }
        }
        match self.state {
            TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2 => {
                self.accept_data(seg.seq, &seg.payload, seg.flags & FIN != 0);
            }
            TcpState::TimeWait => {
                if seg.flags & FIN != 0 {
                    self.need_ack = true;
                    self.timewait_deadline = Some(self.now.saturating_add(self.timewait_ms));
                }
            }
            TcpState::CloseWait | TcpState::LastAck | TcpState::Closing => {
                if !seg.payload.is_empty() || seg.flags & FIN != 0 {
                    self.need_ack = true;
                }
            }
            _ => {}
        }
    }

    fn on_rst(&mut self, seg: &TcpSegment) {
        let ok = match self.state {
            TcpState::SynSent => seg.flags & ACK != 0 && self.ack_in_flight(seg.ack),
            TcpState::Closed | TcpState::Listen => false,
            _ => {
                let win = (self.advertised_window() as u32).max(1);
                let end = self.rcv_nxt.wrapping_add(win);
                seq_le(self.rcv_nxt, seg.seq) && seq_lt(seg.seq, end) || seg.seq == self.rcv_nxt
            }
        };
        if ok {
            self.fail("connection reset", true);
        }
    }

    pub fn recv_is_empty(&self) -> bool {
        self.recv_buf.is_empty()
    }

    pub fn abort(&mut self) {
        if self.state != TcpState::Closed {
            self.fail("aborted", false);
        }
    }

    pub fn rst_segment(&self) -> OutSeg {
        let mut flags = RST;
        if self.got_syn {
            flags |= ACK;
        }
        OutSeg {
            seq: self.snd_nxt,
            ack: self.rcv_nxt,
            flags,
            window: 0,
            mss: None,
            payload: Vec::new(),
        }
    }

    fn ack_in_flight(&self, ack: u32) -> bool {
        seq_lt(self.snd_una, ack) && seq_le(ack, self.snd_nxt) || ack == self.snd_nxt && ack != self.snd_una
    }

    fn apply_ack(&mut self, ack: u32) {
        if !seq_lt(self.snd_una, ack) || seq_lt(self.snd_nxt, ack) {
            return;
        }
        self.snd_una = ack;
        let old = std::mem::take(&mut self.unacked);
        for sent in old {
            if let Some(trimmed) = trim_sent(sent, ack) {
                self.unacked.push_back(trimmed);
            }
        }
        if self.unacked.is_empty() {
            self.retransmit_at = None;
            self.retries = 0;
            self.rto = self.rto_init;
        } else {
            self.retries = 0;
            self.rto = self.rto_init;
            self.arm(self.now);
        }
        if self.fin_sent && !self.unacked.iter().any(|s| s.fin) {
            self.our_fin_acked = true;
        }
    }

    fn on_fin_progress(&mut self) {
        if !self.our_fin_acked {
            return;
        }
        match self.state {
            TcpState::FinWait1 => self.state = TcpState::FinWait2,
            TcpState::Closing => self.enter_timewait(),
            TcpState::LastAck => {
                self.state = TcpState::Closed;
                self.fully_closed = true;
            }
            _ => {}
        }
    }

    fn accept_data(&mut self, seq: u32, data: &[u8], fin: bool) {
        if self.fin_received {
            if !data.is_empty() || fin {
                self.need_ack = true;
            }
            return;
        }
        if data.is_empty() && !fin {
            return;
        }
        let span = data.len() as u32 + u32::from(fin);
        if !self.in_window(seq, span) {
            let end = seq.wrapping_add(span);
            if seq_le(end, self.rcv_nxt) {
                self.need_ack = true;
            }
            return;
        }
        if self.ooo.len() >= 32 {
            self.need_ack = true;
            return;
        }
        self.ooo.push(OooSeg {
            seq,
            data: data.to_vec(),
            fin,
        });
        self.need_ack = true;
        self.drain_ooo();
    }

    fn in_window(&self, seq: u32, len: u32) -> bool {
        if len == 0 {
            return false;
        }
        let win_end = self.rcv_nxt.wrapping_add(self.recv_cap as u32);
        let seg_end = seq.wrapping_add(len);
        seq_lt(seq, win_end) && seq_lt(self.rcv_nxt, seg_end)
    }

    fn drain_ooo(&mut self) {
        for _ in 0..64 {
            let idx = self.ooo.iter().position(|seg| {
                let span = seg.data.len() as u32 + u32::from(seg.fin);
                let end = seg.seq.wrapping_add(span);
                // Fully old, or overlapping the next byte we need.
                seq_le(end, self.rcv_nxt) || (seq_le(seg.seq, self.rcv_nxt) && seq_lt(self.rcv_nxt, end))
            });
            let Some(idx) = idx else { break };
            let seg = self.ooo.remove(idx);
            let span = seg.data.len() as u32 + u32::from(seg.fin);
            let end = seg.seq.wrapping_add(span);
            if seq_le(end, self.rcv_nxt) {
                self.need_ack = true;
                continue;
            }
            let skip = self.rcv_nxt.wrapping_sub(seg.seq) as usize;
            let data = if skip >= seg.data.len() {
                &[][..]
            } else {
                &seg.data[skip..]
            };
            let room = self.recv_cap.saturating_sub(self.recv_buf.len());
            if data.is_empty() {
                let fin_seq = seg.seq.wrapping_add(seg.data.len() as u32);
                if seg.fin && self.rcv_nxt == fin_seq {
                    self.take_fin();
                }
                continue;
            }
            if room == 0 {
                self.ooo.push(seg);
                self.need_ack = true;
                return;
            }
            let n = data.len().min(room);
            self.recv_buf.extend(data[..n].iter().copied());
            self.rcv_nxt = self.rcv_nxt.wrapping_add(n as u32);
            self.need_ack = true;
            if n < data.len() {
                self.ooo.push(OooSeg {
                    seq: self.rcv_nxt,
                    data: data[n..].to_vec(),
                    fin: seg.fin,
                });
                return;
            }
            if seg.fin {
                let fin_seq = seg.seq.wrapping_add(seg.data.len() as u32);
                if self.rcv_nxt == fin_seq {
                    self.take_fin();
                }
            }
        }
    }

    fn take_fin(&mut self) {
        if self.fin_received {
            return;
        }
        self.fin_received = true;
        self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
        self.need_ack = true;
        match self.state {
            TcpState::Established => self.state = TcpState::CloseWait,
            TcpState::FinWait1 => {
                if self.our_fin_acked {
                    self.enter_timewait();
                } else {
                    self.state = TcpState::Closing;
                }
            }
            TcpState::FinWait2 => self.enter_timewait(),
            _ => {}
        }
    }

    fn enter_timewait(&mut self) {
        self.state = TcpState::TimeWait;
        self.timewait_deadline = Some(self.now.saturating_add(self.timewait_ms));
    }

    fn emit_data(&mut self, out: &mut Vec<OutSeg>) {
        while !self.send_buf.is_empty() {
            let in_flight = self.snd_nxt.wrapping_sub(self.snd_una);
            let wnd = self.snd_wnd as u32;
            if wnd == 0 || in_flight >= wnd {
                break;
            }
            let space = (wnd - in_flight) as usize;
            let n = space.min(self.snd_mss as usize).min(self.send_buf.len());
            if n == 0 {
                break;
            }
            let data: Vec<u8> = self.send_buf.drain(..n).collect();
            let sent = Sent {
                seq: self.snd_nxt,
                data: data.clone(),
                syn: false,
                fin: false,
            };
            out.push(self.to_out(&sent));
            self.unacked.push_back(sent);
            self.snd_nxt = self.snd_nxt.wrapping_add(n as u32);
            self.arm_if_idle();
            self.need_ack = false;
        }
    }

    fn maybe_fin(&mut self, out: &mut Vec<OutSeg>) {
        if self.fin_sent || !self.app_closed || !self.send_buf.is_empty() {
            return;
        }
        if self.unacked.iter().any(|s| s.syn || !s.data.is_empty()) {
            return;
        }
        let next = match self.state {
            TcpState::Established => TcpState::FinWait1,
            TcpState::CloseWait => TcpState::LastAck,
            _ => return,
        };
        let sent = Sent {
            seq: self.snd_nxt,
            data: Vec::new(),
            syn: false,
            fin: true,
        };
        out.push(self.to_out(&sent));
        self.unacked.push_back(sent);
        self.snd_nxt = self.snd_nxt.wrapping_add(1);
        self.fin_sent = true;
        self.state = next;
        self.arm_if_idle();
    }

    fn advertised_window(&self) -> u16 {
        let ooo: usize = self.ooo.iter().map(|s| s.data.len()).sum();
        let free = self.recv_cap.saturating_sub(self.recv_buf.len()).saturating_sub(ooo);
        free.min(u16::MAX as usize) as u16
    }

    fn pure_ack(&self) -> OutSeg {
        OutSeg {
            seq: self.snd_nxt,
            ack: self.rcv_nxt,
            flags: ACK,
            window: self.advertised_window(),
            mss: None,
            payload: Vec::new(),
        }
    }

    fn to_out(&self, sent: &Sent) -> OutSeg {
        let mut flags = 0u8;
        if sent.syn {
            flags |= SYN;
        }
        if sent.fin {
            flags |= FIN;
        }
        if self.got_syn {
            flags |= ACK;
        }
        if !sent.data.is_empty() {
            flags |= PSH;
        }
        OutSeg {
            seq: sent.seq,
            ack: self.rcv_nxt,
            flags,
            window: self.advertised_window(),
            mss: if sent.syn { Some(self.our_mss) } else { None },
            payload: sent.data.clone(),
        }
    }

    fn arm(&mut self, now: u64) {
        self.retransmit_at = Some(now.saturating_add(self.rto));
    }

    fn arm_if_idle(&mut self) {
        if self.retransmit_at.is_none() && !self.unacked.is_empty() {
            self.arm(self.now);
        }
    }

    fn fail(&mut self, reason: &str, remote: bool) {
        self.state = TcpState::Closed;
        self.fully_closed = true;
        self.reset_reason = Some(reason.to_string());
        self.remote_reset = remote;
        self.unacked.clear();
        self.retransmit_at = None;
    }
}

/// Drop sequence numbers that `ack` has covered. SYN occupies the first byte, FIN the last.
fn trim_sent(mut sent: Sent, ack: u32) -> Option<Sent> {
    let mut guard = 0;
    while seq_lt(sent.seq, ack) && guard < 8 {
        guard += 1;
        if sent.syn {
            sent.syn = false;
            sent.seq = sent.seq.wrapping_add(1);
            continue;
        }
        if !sent.data.is_empty() {
            let dist = ack.wrapping_sub(sent.seq) as usize;
            if dist >= sent.data.len() {
                sent.seq = sent.seq.wrapping_add(sent.data.len() as u32);
                sent.data.clear();
                continue;
            }
            sent.data.drain(..dist);
            sent.seq = ack;
            break;
        }
        if sent.fin {
            sent.fin = false;
            sent.seq = sent.seq.wrapping_add(1);
            continue;
        }
        break;
    }
    if sent.syn || sent.fin || !sent.data.is_empty() {
        Some(sent)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segment_roundtrip_carries_mss() {
        let src = std::net::Ipv4Addr::new(10, 0, 0, 1);
        let dst = std::net::Ipv4Addr::new(10, 0, 0, 2);
        let raw = build(1234, 80, 100, 0, SYN, 16384, Some(1240), &[], src, dst);
        let seg = parse(&raw, src, dst).unwrap();
        assert_eq!(seg.src_port, 1234);
        assert_eq!(seg.flags & SYN, SYN);
        assert_eq!(seg.mss, Some(1240));
        assert_eq!(seg.seq, 100);
    }
}
