//! Safe Linux entry points into the shared packet layout and wire-format code.
use crate::{
    packet::packet_layout,
    packet_write::finish_assembly,
    protocol::{http, positions::Position, probe, tls},
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const TCP: u8 = 6;
const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;
const URG: u8 = 0x20;
const CWR: u8 = 0x80;
pub const PASS: u8 = crate::packet_policy::VERDICT_PASS;
pub const MODIFY: u8 = crate::packet_policy::VERDICT_MODIFY;
pub const DROP: u8 = crate::packet_policy::VERDICT_DROP;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PayloadKind {
    Empty,
    Other,
    HttpRequest,
    TlsClientHello,
}

impl PayloadKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Other => "unknown",
            Self::HttpRequest => "http_req",
            Self::TlsClientHello => "tls_client_hello",
        }
    }

    fn engine_id(self) -> u32 {
        match self {
            Self::HttpRequest => probe::HTTP_REQUEST,
            Self::TlsClientHello => probe::TLS_CLIENT_HELLO,
            Self::Empty | Self::Other => probe::UNKNOWN,
        }
    }
}

pub struct SplitPosition(Position);

impl SplitPosition {
    pub fn parse(text: &str) -> Option<Self> {
        Position::from_argument(text).map(Self)
    }
}

pub struct TcpPacket<'a> {
    bytes: &'a [u8],
    ip_len: usize,
    payload_at: usize,
    version: u8,
}

impl<'a> TcpPacket<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let layout = packet_layout(bytes, false);
        if layout.protocol != TCP
            || layout.transport_header_len == 0
            || layout.packet_len != bytes.len()
        {
            return None;
        }
        Some(Self {
            bytes,
            ip_len: layout.ip_header_len,
            payload_at: layout.ip_header_len + layout.transport_header_len,
            version: layout.version,
        })
    }

    fn address(&self, v4_at: usize, v6_at: usize) -> IpAddr {
        if self.version == 4 {
            let bytes: [u8; 4] = self.bytes[v4_at..v4_at + 4].try_into().unwrap();
            Ipv4Addr::from(bytes).into()
        } else {
            let bytes: [u8; 16] = self.bytes[v6_at..v6_at + 16].try_into().unwrap();
            Ipv6Addr::from(bytes).into()
        }
    }

    pub fn source(&self) -> IpAddr {
        self.address(12, 8)
    }

    pub fn destination(&self) -> IpAddr {
        self.address(16, 24)
    }

    pub fn source_port(&self) -> u16 {
        u16::from_be_bytes(self.bytes[self.ip_len..self.ip_len + 2].try_into().unwrap())
    }

    pub fn destination_port(&self) -> u16 {
        u16::from_be_bytes(
            self.bytes[self.ip_len + 2..self.ip_len + 4]
                .try_into()
                .unwrap(),
        )
    }

    pub fn sequence(&self) -> u32 {
        u32::from_be_bytes(
            self.bytes[self.ip_len + 4..self.ip_len + 8]
                .try_into()
                .unwrap(),
        )
    }

    pub fn flags(&self) -> u8 {
        self.bytes[self.ip_len + 13]
    }

    pub fn payload(&self) -> &'a [u8] {
        &self.bytes[self.payload_at..]
    }

    pub fn payload_kind(&self) -> PayloadKind {
        let payload = self.payload();
        if payload.is_empty() {
            PayloadKind::Empty
        } else if tls::client_partial(payload) {
            PayloadKind::TlsClientHello
        } else if http::request(payload) {
            PayloadKind::HttpRequest
        } else {
            PayloadKind::Other
        }
    }

    fn can_rewrite(&self) -> bool {
        let bare_ip =
            (self.version == 4 && self.ip_len == 20) || (self.version == 6 && self.ip_len == 40);
        if !bare_ip || self.flags() & (FIN | SYN | RST | URG) != 0 || self.flags() & ACK == 0 {
            return false;
        }
        let mut options = &self.bytes[self.ip_len + 20..self.payload_at];
        while let Some(&kind) = options.first() {
            match kind {
                0 => return true,
                1 => options = &options[1..],
                5 if options
                    .get(1)
                    .is_some_and(|len| matches!(len, 10 | 18 | 26 | 34)) =>
                {
                    let Some(rest) = options.get(usize::from(options[1])..) else {
                        return false;
                    };
                    options = rest;
                }
                8 if options.get(1) == Some(&10) => {
                    let Some(rest) = options.get(10..) else {
                        return false;
                    };
                    options = rest;
                }
                _ => return false,
            }
        }
        true
    }

    pub fn replace_payload(&self, replacement: &[u8]) -> Option<Vec<u8>> {
        if !self.can_rewrite() || replacement.len() != self.payload().len() {
            return None;
        }
        let mut packet = self.bytes.to_vec();
        packet[self.payload_at..].copy_from_slice(replacement);
        self.finish(&mut packet)?;
        Some(packet)
    }

    pub fn split(&self, kind: PayloadKind, positions: &[SplitPosition]) -> Option<Vec<Vec<u8>>> {
        if !self.can_rewrite()
            || !matches!(kind, PayloadKind::HttpRequest | PayloadKind::TlsClientHello)
        {
            return None;
        }
        let payload = self.payload();
        let mut boundaries: Vec<_> = positions
            .iter()
            .filter_map(|pos| pos.0.in_payload(payload, kind.engine_id()))
            .filter(|offset| *offset != 0 && *offset < payload.len())
            .collect();
        if boundaries.is_empty() {
            return None;
        }
        boundaries.sort_unstable();
        boundaries.dedup();
        boundaries.insert(0, 0);
        boundaries.push(payload.len());
        boundaries
            .windows(2)
            .map(|ends| self.segment(payload, ends[0], ends[1]))
            .collect()
    }

    fn segment(&self, payload: &[u8], start: usize, end: usize) -> Option<Vec<u8>> {
        let mut packet = self.bytes[..self.payload_at].to_vec();
        packet.extend_from_slice(&payload[start..end]);
        let seq = self.sequence().wrapping_add(start as u32);
        packet[self.ip_len + 4..self.ip_len + 8].copy_from_slice(&seq.to_be_bytes());
        if end != payload.len() {
            packet[self.ip_len + 13] &= !PSH;
        }
        if start != 0 {
            packet[self.ip_len + 13] &= !CWR;
        }
        if self.version == 4 {
            // Linux fills the IPv4 ID of each raw packet independently.
            packet[4..6].fill(0);
        }
        self.finish(&mut packet)?;
        Some(packet)
    }

    fn finish(&self, packet: &mut [u8]) -> Option<()> {
        (finish_assembly(packet, self.ip_len, self.version, TCP, false, 0).ok()? == packet.len())
            .then_some(())
    }
}
