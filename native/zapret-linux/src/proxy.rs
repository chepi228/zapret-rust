use crate::{config::Settings, tls};
use anyhow::{Context, Result, bail, ensure};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, lookup_host},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};

const MAX_TUNNELS: usize = 96;
const GREETING_LIMIT: Duration = Duration::from_secs(4);
const CONNECT_LIMIT: Duration = Duration::from_secs(8);
const ADDRESS_LIMIT: Duration = Duration::from_millis(1750);
const EMPTY_BOUND: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

#[derive(Clone)]
pub(crate) enum Host {
    Ip(IpAddr),
    Name(String),
}

#[derive(Clone)]
pub(crate) struct Destination {
    pub host: Host,
    pub port: u16,
}

impl Destination {
    pub fn from_url(url: &url::Url) -> Result<Self> {
        let host = match url.host().context("В URL нет сервера")? {
            url::Host::Domain(domain) => named_host(domain)?,
            url::Host::Ipv4(ip) => Host::Ip(ip.into()),
            url::Host::Ipv6(ip) => Host::Ip(ip.into()),
        };
        Ok(Self {
            host,
            port: url.port_or_known_default().context("В URL нет порта")?,
        })
    }

    fn encode(&self, buffer: &mut Vec<u8>) {
        match &self.host {
            Host::Ip(IpAddr::V4(ip)) => {
                buffer.push(1);
                buffer.extend_from_slice(&ip.octets());
            }
            Host::Ip(IpAddr::V6(ip)) => {
                buffer.push(4);
                buffer.extend_from_slice(&ip.octets());
            }
            Host::Name(host) => {
                buffer.extend([3, host.len() as u8]);
                buffer.extend_from_slice(host.as_bytes());
            }
        }
        buffer.extend_from_slice(&self.port.to_be_bytes());
    }

    fn reframe(&self, settings: &Settings) -> bool {
        match &self.host {
            Host::Name(host) => settings.applies_to(host, self.port),
            Host::Ip(_) => false,
        }
    }
}

fn named_host(name: &str) -> Result<Host> {
    if name.trim_end_matches('.').eq_ignore_ascii_case("localhost") {
        Ok(Host::Name("localhost".into()))
    } else if let Ok(ip) = name.parse() {
        Ok(Host::Ip(ip))
    } else {
        Ok(Host::Name(zapret_core::normalize_domain(name)?))
    }
}

async fn read_destination(socket: &mut TcpStream, kind: u8) -> Result<Destination> {
    let host = match kind {
        1 => {
            let mut data = [0; 4];
            socket.read_exact(&mut data).await?;
            Host::Ip(Ipv4Addr::from(data).into())
        }
        3 => {
            let len = usize::from(socket.read_u8().await?);
            ensure!((1..=253).contains(&len), "Некорректная длина имени SOCKS5");
            let mut data = [0; 253];
            socket.read_exact(&mut data[..len]).await?;
            let name = std::str::from_utf8(&data[..len])?;
            named_host(name)?
        }
        4 => {
            let mut data = [0; 16];
            socket.read_exact(&mut data).await?;
            Host::Ip(Ipv6Addr::from(data).into())
        }
        _ => bail!("Неизвестный формат адреса SOCKS5"),
    };
    let port = socket.read_u16().await?;
    Ok(Destination { host, port })
}

async fn reply(socket: &mut TcpStream, code: u8, bound: SocketAddr) -> io::Result<()> {
    let mut output = Vec::with_capacity(22);
    output.extend([5, code, 0]);
    Destination {
        host: Host::Ip(bound.ip()),
        port: bound.port(),
    }
    .encode(&mut output);
    socket.write_all(&output).await
}

async fn accept_request(client: &mut TcpStream) -> Result<Option<Destination>> {
    let mut greeting = [0; 2];
    client.read_exact(&mut greeting).await?;
    ensure!(greeting[0] == 5, "Ожидалось соединение SOCKS5");
    let count = usize::from(greeting[1]);
    let mut methods = [0; 255];
    client.read_exact(&mut methods[..count]).await?;
    if !methods[..count].contains(&0) {
        client.write_all(&[5, 255]).await?;
        return Ok(None);
    }
    client.write_all(&[5, 0]).await?;
    let mut request = [0; 4];
    client.read_exact(&mut request).await?;
    ensure!(
        request[0] == 5 && request[2] == 0,
        "Некорректный запрос SOCKS5"
    );
    if request[1] != 1 {
        reply(client, 7, EMPTY_BOUND).await?;
        return Ok(None);
    }
    if !matches!(request[3], 1 | 3 | 4) {
        reply(client, 8, EMPTY_BOUND).await?;
        return Ok(None);
    }
    let destination = read_destination(client, request[3]).await?;
    Ok(Some(destination))
}

async fn connect(destination: &Destination, listener: SocketAddr) -> io::Result<TcpStream> {
    let allowed = |peer: &SocketAddr| {
        let ip = peer.ip().to_canonical();
        peer.port() > 0
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && ip != Ipv4Addr::BROADCAST
            && !(peer.port() == listener.port() && ip == listener.ip().to_canonical())
    };
    let addresses = match &destination.host {
        Host::Ip(ip) => vec![SocketAddr::new(*ip, destination.port)],
        Host::Name(host) => {
            let addresses = lookup_host((host.as_str(), destination.port)).await?;
            zapret_core::connection_addresses(addresses.filter(allowed), 8)
        }
    };
    let mut error = io::ErrorKind::AddrNotAvailable.into();
    for peer in addresses.iter().filter(|peer| allowed(peer)) {
        match timeout(ADDRESS_LIMIT, TcpStream::connect(peer)).await {
            Ok(Ok(socket)) => return Ok(socket),
            Ok(Err(failure)) => error = failure,
            Err(failure) => error = failure.into(),
        }
    }
    Err(error)
}

async fn tunnel(mut client: TcpStream, listener: SocketAddr, settings: &Settings) -> Result<()> {
    let Some(destination) = timeout(GREETING_LIMIT, accept_request(&mut client)).await?? else {
        return Ok(());
    };
    if destination.port == 0 {
        reply(&mut client, 2, EMPTY_BOUND).await?;
        return Ok(());
    }
    let route = async {
        if let Some(upstream) = settings.upstream {
            open(upstream, &destination)
                .await
                .context("Следующий SOCKS5")
        } else {
            Ok(connect(&destination, listener).await?)
        }
    };
    let server = match timeout(CONNECT_LIMIT, route).await {
        Ok(Ok(server)) => server,
        outcome => {
            let code = match outcome {
                Ok(Err(error))
                    if error
                        .downcast_ref::<io::Error>()
                        .is_some_and(|error| error.kind() == io::ErrorKind::ConnectionRefused) =>
                {
                    5
                }
                _ => 4,
            };
            reply(&mut client, code, EMPTY_BOUND).await?;
            return Ok(());
        }
    };
    client.set_nodelay(true)?;
    server.set_nodelay(true)?;
    reply(&mut client, 0, server.local_addr()?).await?;
    tls::relay(client, server, destination.reframe(settings)).await?;
    Ok(())
}

pub(crate) async fn serve(listener: TcpListener, settings: Arc<Settings>) -> Result<()> {
    let local = listener.local_addr()?;
    ensure!(
        local.ip().is_loopback(),
        "Слушатель SOCKS5 должен быть локальным"
    );
    ensure!(
        settings.upstream != Some(local),
        "SOCKS5 не может направлять запросы на свой порт"
    );
    let permits = Arc::new(Semaphore::new(MAX_TUNNELS));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            result = listener.accept() => {
                let (client, peer) = result?;
                if peer.ip().is_loopback()
                    && let Ok(permit) = permits.clone().try_acquire_owned()
                {
                    let settings = settings.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        let _ = tunnel(client, local, &settings).await;
                    });
                }
            }
            _ = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
}

pub(crate) async fn greet(proxy: SocketAddr) -> Result<TcpStream> {
    let mut socket = TcpStream::connect(proxy).await?;
    socket.write_all(&[5, 1, 0]).await?;
    let mut greeting = [0; 2];
    socket.read_exact(&mut greeting).await?;
    ensure!(greeting == [5, 0], "Нет ответа SOCKS5");
    Ok(socket)
}

pub(crate) async fn open(proxy: SocketAddr, destination: &Destination) -> Result<TcpStream> {
    let mut socket = greet(proxy).await?;
    let mut request = vec![5, 1, 0];
    destination.encode(&mut request);
    socket.write_all(&request).await?;
    let mut response = [0; 4];
    socket.read_exact(&mut response).await?;
    ensure!(
        response[..3] == [5, 0, 0],
        "SOCKS5 вернул код {}",
        response[1]
    );
    read_destination(&mut socket, response[3]).await?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn assert_passes_stream(upstream: Option<SocketAddr>) {
        let endpoint = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = endpoint.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = endpoint.accept().await.unwrap();
            let mut input = [0u8; 4];
            stream.read_exact(&mut input).await.unwrap();
            assert_eq!(&input, b"ping");
            stream.write_all(b"pong").await.unwrap();
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let settings = Settings {
            upstream,
            ..Settings::default()
        };
        let proxy = tokio::spawn(serve(listener, Arc::new(settings)));
        let scenario = async {
            let mut client = open(
                address,
                &Destination {
                    host: Host::Name("localhost".into()),
                    port: destination.port(),
                },
            )
            .await
            .unwrap();
            client.write_all(b"ping").await.unwrap();
            let mut input = [0; 4];
            client.read_exact(&mut input).await.unwrap();
            assert_eq!(&input, b"pong");
            if upstream.is_none() {
                assert!(
                    open(
                        address,
                        &Destination {
                            host: Host::Ip(address.ip()),
                            port: address.port(),
                        }
                    )
                    .await
                    .is_err()
                );
            }
            server.await.unwrap();
        };
        timeout(Duration::from_secs(3), scenario).await.unwrap();
        proxy.abort();
    }

    #[tokio::test]
    async fn socks_passes_the_stream_and_rejects_connections_to_itself() {
        assert_passes_stream(None).await;
    }

    #[tokio::test]
    async fn socks_passes_the_stream_through_another_local_proxy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let upstream = tokio::spawn(serve(listener, Arc::new(Settings::default())));
        assert_passes_stream(Some(address)).await;
        upstream.abort();
    }
}
