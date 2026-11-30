use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::{
    io::{self, ErrorKind},
    net::{IpAddr, SocketAddr, SocketAddrV6},
};

#[derive(Default)]
pub(super) struct Output {
    ipv4: Option<Raw>,
    ipv6: Option<Raw>,
}

struct Raw {
    socket: Socket,
    mark: u32,
}

impl Raw {
    fn new(domain: Domain, mark: u32) -> io::Result<Self> {
        let socket = Socket::new(domain, Type::RAW, Some(Protocol::from(libc::IPPROTO_RAW)))?;
        if domain == Domain::IPV4 {
            socket.set_header_included_v4(true)?;
        } else {
            socket.set_header_included_v6(true)?;
        }
        socket.set_mark(mark)?;
        socket.set_nonblocking(true)?;
        Ok(Self { socket, mark })
    }
}

impl Output {
    pub(super) fn segments(
        &mut self,
        address: IpAddr,
        ifindex: u32,
        mark: u32,
        segments: &[Vec<u8>],
    ) -> io::Result<()> {
        let (slot, domain, destination) = match address {
            IpAddr::V4(_) => (&mut self.ipv4, Domain::IPV4, SocketAddr::new(address, 0)),
            IpAddr::V6(ip) => (
                &mut self.ipv6,
                Domain::IPV6,
                SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    0,
                    0,
                    if ip.is_unicast_link_local() {
                        ifindex
                    } else {
                        0
                    },
                )),
            ),
        };
        if slot.is_none() {
            *slot = Some(Raw::new(domain, mark)?);
        }
        let raw = slot.as_mut().expect("raw socket was initialized");
        if raw.mark != mark {
            raw.socket.set_mark(mark)?;
            raw.mark = mark;
        }
        let destination = SockAddr::from(destination);
        for segment in segments {
            match raw.socket.send_to(segment, &destination)? {
                written if written == segment.len() => {}
                _ => {
                    return Err(io::Error::new(
                        ErrorKind::WriteZero,
                        "Неполная отправка пакета",
                    ));
                }
            }
        }
        Ok(())
    }
}
