use bytes::{Buf, BytesMut};
use futures_util::SinkExt;
use std::io;
use tokio_stream::StreamExt;

use std::pin::Pin;
use std::task::Poll;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, ToSocketAddrs};
use tokio_util::codec::{Decoder, Encoder, Framed};

use crate::{SOCKS5_RESERVED, SOCKS5_VERSION};

use super::{
    AuthMethod, Scoks5Status, Socks5Address, Socks5Command, Socks5Request, Socks5Response,
    decode_res,
};

struct ClientCodec;

enum ClientRequest {
    Handshake,
    Connect(Socks5Request),
}

enum ClientResponse {
    HandshakeSuccess,
    ConnectResponse(Socks5Response),
}

impl Decoder for ClientCodec {
    type Item = ClientResponse;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        dbg!(&src);
        if src.len() < 2 {
            return Ok(None);
        }

        match src[0] {
            SOCKS5_VERSION if src.len() == 2 => {
                let version = src[0];
                let method = src[1];
                src.advance(2);

                if version != SOCKS5_VERSION {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Invalid SOCKS version",
                    ));
                }
                if method != AuthMethod::NoAuth as u8 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Server requires authentication",
                    ));
                }
                Ok(Some(ClientResponse::HandshakeSuccess))
            }
            SOCKS5_VERSION => {
                match decode_res(src)? {
                    Some((response, address, port)) => {
                        Ok(Some(ClientResponse::ConnectResponse(Socks5Response {
                            address,
                            port,
                            response,
                        })))
                    }
                    None => Ok(None), // Not enough data yet
                }
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid response version",
            )),
        }
    }
}

impl Encoder<ClientRequest> for ClientCodec {
    type Error = io::Error;

    fn encode(&mut self, item: ClientRequest, dst: &mut BytesMut) -> Result<(), Self::Error> {
        match item {
            ClientRequest::Handshake => {
                dst.extend_from_slice(&[SOCKS5_VERSION, 0x01, AuthMethod::NoAuth as u8]); // VER, NMETHODS, METHODS (no auth)
            }
            ClientRequest::Connect(req) => {
                dst.reserve(22); // Max size for IPv6 request
                dst.extend_from_slice(&[SOCKS5_VERSION, req.command as u8, SOCKS5_RESERVED]); // VER, CMD, RSV
                req.address.to_bytes(dst);
                dst.extend_from_slice(&req.port.to_be_bytes());
            }
        }
        Ok(())
    }
}

/// An asynchronous SOCKS5 client for connecting through proxy servers.
/// 
/// # Example
/// ```rust,no_run
/// use socks5x::client::Socks5Client;
/// use socks5x::Socks5Address;
/// 
/// use tokio::io::{AsyncReadExt, AsyncWriteExt};
/// 
/// #[tokio::main]
/// async fn main() -> Result<(), Box<dyn std::error::Error>> {
///     let client = Socks5Client::connect("127.0.0.1:1080").await?;
///     
///     let mut stream = client
///         .request_connect(Socks5Address::from("httpbin.org"), 80)
///         .await?;
///     
///     let request = "GET /ip HTTP/1.1\r\nHost: httpbin.org\r\nConnection: close\r\n\r\n";
///     stream.write_all(request.as_bytes()).await?;
///     
///     let mut response = String::new();
///     stream.read_to_string(&mut response).await?;
///     println!("Response: {}", response);
///     
///     Ok(())
/// }
/// ```
pub struct Socks5Client {
    framed: Framed<TcpStream, ClientCodec>,
}

impl Socks5Client {
    /// Creates a new SOCKS5 client and connects to the specified proxy server.
    /// This method establishes a TCP connection to the proxy server and performs
    /// the initial SOCKS5 handshake to negotiate the authentication method.
    /// Currently only supports no-authentication mode.
    pub async fn connect(proxy_addr: impl ToSocketAddrs) -> io::Result<Self> {
        let stream = TcpStream::connect(proxy_addr).await?;
        let mut client = Socks5Client {
            framed: Framed::new(stream, ClientCodec),
        };

        client.handshake().await?;
        Ok(client)
    }

    /// Performs the SOCKS5 authentication handshake with the proxy server.
    async fn handshake(&mut self) -> io::Result<()> {
        self.framed.send(ClientRequest::Handshake).await?;
        self.framed.flush().await?;

        match self.framed.next().await.transpose()? {
            Some(ClientResponse::HandshakeSuccess) => Ok(()),
            Some(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Unexpected response to handshake",
            )),
            None => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "No handshake response from server",
            )),
        }
    }
    /// Requests a connection to the destination server through the SOCKS5 proxy.
    /// 
    /// This method consumes the client and returns a stream that can be used for
    /// direct communication with the destination server. All data sent through
    /// this stream will be tunneled through the SOCKS5 proxy.
    pub async fn request_connect(
        mut self,
        dest_addr: Socks5Address,
        dest_port: u16,
    ) -> io::Result<Socks5ClientStream> {
        let request = Socks5Request {
            address: dest_addr,
            port: dest_port,
            command: Socks5Command::Connect,
        };

        self.framed.send(ClientRequest::Connect(request)).await?;
        self.framed.flush().await?;

        if let Some(ClientResponse::ConnectResponse(response)) =
            self.framed.next().await.transpose()?
        {
            if response.response != Scoks5Status::RequestGranted {
                return Err(io::Error::other(format!(
                    "SOCKS5 request failed with status: {:?}",
                    response.response
                )));
            }
            Ok(Socks5ClientStream(self.framed.into_inner()))
        } else {
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "No response from server",
            ))
        }
    }
}

pub struct Socks5ClientStream(TcpStream);

impl AsyncRead for Socks5ClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for Socks5ClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut std::task::Context) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
