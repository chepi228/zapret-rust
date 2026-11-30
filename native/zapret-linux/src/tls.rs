//! Reframe a complete initial ClientHello using valid plaintext TLS record headers.
//! Both peer identity and all handshake bytes remain the client's property.
use std::{io, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, timeout_at},
};

const HEADER: usize = 5;
const MAX_PLAINTEXT: usize = 16 * 1024;
const FIRST_RECORD_WINDOW: Duration = Duration::from_millis(800);

fn record_size(header: &[u8]) -> Option<usize> {
    let [22, 3, 1..=3, high, low] = *header else {
        return None;
    };
    let len = usize::from(u16::from_be_bytes([high, low]));
    (4..=MAX_PLAINTEXT).contains(&len).then_some(len + HEADER)
}

fn reframe(first: &[u8]) -> Option<Vec<u8>> {
    let header = first.get(..HEADER)?;
    if record_size(header)? != first.len() {
        return None;
    }
    let payload = &first[HEADER..];
    let [1, high, mid, low] = payload[..4] else {
        return None;
    };
    let handshake_len = u32::from_be_bytes([0, high, mid, low]) as usize;
    if handshake_len + 4 != payload.len() || handshake_len < 41 {
        return None;
    }
    let (left, right) = payload.split_at(payload.len() / 2);
    let mut output = Vec::with_capacity(first.len() + HEADER);
    for part in [left, right] {
        output.extend_from_slice(&header[..3]);
        output.extend_from_slice(&(part.len() as u16).to_be_bytes());
        output.extend_from_slice(part);
    }
    Some(output)
}

/// Previously consumed bytes remain in the caller's buffer even if the client stalls.
async fn fill_until(
    client: &mut TcpStream,
    bytes: &mut Vec<u8>,
    length: usize,
    deadline: Instant,
) -> io::Result<()> {
    let mut buffer = [0u8; 4096];
    while bytes.len() < length {
        let amount = (length - bytes.len()).min(buffer.len());
        match timeout_at(deadline, client.read(&mut buffer[..amount])).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(read)) => bytes.extend_from_slice(&buffer[..read]),
            Ok(Err(error)) => return Err(error),
        }
    }
    Ok(())
}

pub(crate) async fn relay(
    mut client: TcpStream,
    mut server: TcpStream,
    tls_records: bool,
) -> io::Result<()> {
    if tls_records {
        let deadline = Instant::now() + FIRST_RECORD_WINDOW;
        let mut prefix = Vec::with_capacity(HEADER);
        fill_until(&mut client, &mut prefix, 1, deadline).await?;
        if prefix.first() == Some(&22) {
            fill_until(&mut client, &mut prefix, HEADER, deadline).await?;
            if let Some(size) = record_size(&prefix) {
                fill_until(&mut client, &mut prefix, size, deadline).await?;
            }
        }
        if let Some(records) = reframe(&prefix) {
            server.write_all(&records).await?;
        } else {
            server.write_all(&prefix).await?;
        }
    }
    tokio::io::copy_bidirectional(&mut client, &mut server).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Cursor, Read, Write},
        sync::Arc,
    };
    use tokio::net::TcpListener;

    #[test]
    fn reframe_preserves_every_handshake_byte_and_ignores_partial_records() {
        let hello: Vec<u8> = (1..=96).collect();
        let mut packet = vec![22, 3, 1, 0, 100, 1, 0, 0, 96];
        packet.extend_from_slice(&hello);
        let output = reframe(&packet).unwrap();
        let second = record_size(&output[..HEADER]).unwrap();
        assert_eq!(&output[..3], &packet[..3]);
        assert_eq!(&output[second..second + 3], &packet[..3]);
        let reconstructed = [&output[HEADER..second], &output[second + HEADER..]].concat();
        assert_eq!(reconstructed, &packet[HEADER..]);
        assert!(reframe(&packet[..packet.len() - 1]).is_none());
        packet[5] = 2;
        assert!(reframe(&packet).is_none());
    }

    #[tokio::test]
    async fn reframed_hello_completes_a_trusted_tls_session() {
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der());
        let server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key.into())
            .unwrap();
        let mut client_config = native_tls::TlsConnector::builder();
        client_config.add_root_certificate(native_tls::Certificate::from_der(cert.der()).unwrap());
        let client_config = tokio_native_tls::TlsConnector::from(client_config.build().unwrap());

        let endpoint = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = endpoint.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = listener.local_addr().unwrap();
        let forwarder = tokio::spawn(async move {
            let (client, _) = listener.accept().await.unwrap();
            relay(client, TcpStream::connect(server_addr).await.unwrap(), true)
                .await
                .unwrap();
        });
        let server = tokio::spawn(async move {
            let (socket, _) = endpoint.accept().await.unwrap();
            let mut socket = socket.into_std().unwrap();
            tokio::task::spawn_blocking(move || {
                socket.set_nonblocking(false).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(3)))
                    .unwrap();

                let mut connection =
                    rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
                let mut wire = Vec::new();
                for _ in 0..2 {
                    let mut header = [0u8; HEADER];
                    socket.read_exact(&mut header).unwrap();
                    let amount = record_size(&header).unwrap() - HEADER;
                    wire.extend_from_slice(&header);
                    let start = wire.len();
                    wire.resize(start + amount, 0);
                    socket.read_exact(&mut wire[start..]).unwrap();
                }
                let mut captured = Cursor::new(wire);
                while connection.read_tls(&mut captured).unwrap() > 0 {
                    connection.process_new_packets().unwrap();
                }
                let mut stream = rustls::StreamOwned::new(connection, socket);
                let mut request = [0u8; 4];
                stream.read_exact(&mut request).unwrap();
                assert_eq!(&request, b"ping");
                stream.write_all(b"pong").unwrap();
                stream.flush().unwrap();
            })
            .await
            .unwrap();
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            let client = TcpStream::connect(relay_addr).await.unwrap();
            let mut tls = client_config.connect("localhost", client).await.unwrap();
            tls.write_all(b"ping").await.unwrap();
            let mut response = [0u8; 4];
            tls.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"pong");
            server.await.unwrap();
        })
        .await
        .unwrap();
        forwarder.abort();
    }
}
