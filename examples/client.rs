use tokio::io::{AsyncReadExt, AsyncWriteExt};
use socks5x::client::Socks5Client;
use socks5x::Socks5Address;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = Socks5Client::connect("127.0.0.1:1080").await?;
    
    let mut stream = client
        .request_connect(Socks5Address::from("httpbin.org"), 80)
        .await?;
    
    let request = "GET /ip HTTP/1.1\r\nHost: httpbin.org\r\nConnection: close\r\n\r\n";
    stream.write_all(request.as_bytes()).await?;
    
    let mut response = String::new();
    stream.read_to_string(&mut response).await?;
    println!("Response: {}", response);
    
    Ok(())
}