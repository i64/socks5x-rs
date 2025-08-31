# socks5x

[![Documentation](https://docs.rs/socks5x/badge.svg)](https://docs.rs/socks5x/)
[![crates](https://img.shields.io/crates/v/socks5x.svg)](https://crates.io/crates/socks5x)

A simple, async SOCKS5 proxy library for Rust.

## Features

- Async client and server implementations
- Support for IPv4, IPv6, and domain name addresses
- Custom stream connectors for extensibility

## Usage

### Client

```rust
use socks5x::client::Socks5Client;
use socks5x::Socks5Address;

let client = Socks5Client::connect("127.0.0.1:1080").await?;
let stream = client
    .request_connect(Socks5Address::from("example.com"), 80)
    .await?;
```

### Server

```rust
use socks5x::server::handle_client;
use tokio::net::TcpListener;

let listener = TcpListener::bind("127.0.0.1:1080").await?;
while let Ok((socket, _)) = listener.accept().await {
    tokio::spawn(async move {
        let _ = handle_client(socket).await;
    });
}
```
