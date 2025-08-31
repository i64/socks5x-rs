use bytes::BytesMut;
use futures_util::SinkExt;
use std::{future::Future, io};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_stream::StreamExt;
use tokio_util::codec::{Decoder, Encoder, Framed};

use crate::SOCKS5_RESERVED;

use super::{
    SOCKS5_VERSION, Scoks5Status, Socks5Address, Socks5Command, Socks5Request, Socks5Response,
    decode_res,
};

struct ServerCodec;

impl Decoder for ServerCodec {
    type Item = Socks5Request;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        Ok(decode_res(src)?.map(|(command, address, port)| Self::Item {
            address,
            port,
            command,
        }))
    }
}

impl Encoder<Socks5Response> for ServerCodec {
    type Error = io::Error;

    fn encode(&mut self, item: Socks5Response, dst: &mut BytesMut) -> Result<(), Self::Error> {
        dst.reserve(22); // Max size for IPv6 response
        dst.extend_from_slice(&[SOCKS5_VERSION, item.response as u8, SOCKS5_RESERVED]); // VER, REP, RSV

        item.address.to_bytes(dst);

        dst.extend_from_slice(&item.port.to_be_bytes());
        Ok(())
    }
}

/// Handles a SOCKS5 client connection using the default stream connector.
pub async fn handle_client(socket: TcpStream) -> io::Result<()> {
    handle_client_custom_connector(socket, default_stream_connector).await
}

/// Handles a SOCKS5 client connection with a custom stream connector.
pub async fn handle_client_custom_connector<S, F, Fut>(
    mut socket: TcpStream,
    stream_connector: F,
) -> io::Result<()>
where
    S: ScoksSplitable,
    F: Fn(Socks5Address, u16) -> Fut,
    Fut: Future<Output = io::Result<S>>,
{
    let mut buf = [0u8; 256];
    socket.read_exact(&mut buf[..2]).await?;

    if buf[0] != SOCKS5_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Unsupported SOCKS version",
        ));
    }

    let nmethods = buf[1] as usize;
    socket.read_exact(&mut buf[..nmethods]).await?;

    if !buf[..nmethods].contains(&0x00) {
        // Only support no auth for now
        socket.write_all(&[SOCKS5_VERSION, 0xFF]).await?;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "No supported auth method",
        ));
    }

    socket.write_all(&[SOCKS5_VERSION, 0x00]).await?;

    let mut framed = Framed::new(socket, ServerCodec);

    if let Some(request) = framed.next().await.transpose()? {
        if !matches!(request.command, Socks5Command::Connect) {
            framed
                .send(Socks5Response {
                    response: Scoks5Status::CommandNotSupported,
                    address: Socks5Address::IPv4(std::net::Ipv4Addr::new(0, 0, 0, 0)),
                    port: 0,
                })
                .await?;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Only CONNECT supported",
            ));
        }

        let dest_stream = match stream_connector(request.address, request.port).await {
            Ok(stream) => stream,
            Err(_) => {
                framed
                    .send(Socks5Response {
                        response: Scoks5Status::HostUnreachable,
                        address: Socks5Address::IPv4(std::net::Ipv4Addr::new(0, 0, 0, 0)),
                        port: 0,
                    })
                    .await?;
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "Connection failed",
                ));
            }
        };

        framed
            .send(Socks5Response {
                response: Scoks5Status::RequestGranted,
                address: Socks5Address::IPv4(std::net::Ipv4Addr::new(0, 0, 0, 0)),
                port: 0,
            })
            .await?;
        framed.flush().await?;

        let mut socket = framed.into_inner();
        let (mut client_read, mut client_write) = socket.split();
        let (mut dest_read, mut dest_write) = dest_stream.split_for_socks()?;

        let client_to_dest = tokio::io::copy(&mut client_read, &mut dest_write);
        let dest_to_client = tokio::io::copy(&mut dest_read, &mut client_write);

        tokio::select! {
            rc2d = client_to_dest => rc2d,
            rd2c = dest_to_client => rd2c,
        }?;
    }

    Ok(())
}

/// Trait for splitting bidirectional streams into separate read/write halves for SOCKS5.
pub trait ScoksSplitable {
    /// Splits stream into boxed read and write halves.
    fn split_for_socks(
        self,
    ) -> io::Result<(
        Box<dyn tokio::io::AsyncRead + Unpin + Send>,
        Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
    )>;
}

async fn default_stream_connector(address: Socks5Address, port: u16) -> io::Result<TcpStream> {
    TcpStream::connect((address.to_string(), port)).await
}

impl ScoksSplitable for TcpStream {
    fn split_for_socks(
        self,
    ) -> io::Result<(
        Box<dyn AsyncRead + Unpin + Send>,
        Box<dyn AsyncWrite + Unpin + Send>,
    )> {
        let (read, write) = self.into_split();
        Ok((Box::new(read), Box::new(write)))
    }
}
