use std::time::Duration;

use platform_webhook::{PrivateHosts, WebhookUrl, pinned_client};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn pinned_clients_ignore_the_proxy_environment() {
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let receiver = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let receiver_port = receiver.local_addr().unwrap().port();
    // cargo builds each file under tests/ into a separate test binary
    unsafe {
        std::env::set_var("HTTP_PROXY", format!("http://127.0.0.1:{proxy_port}"));
        std::env::remove_var("NO_PROXY");
        std::env::remove_var("no_proxy");
    }

    let answer = tokio::spawn(async move {
        let (mut connection, _) = receiver.accept().await.unwrap();
        let mut request = [0u8; 1024];
        let _ = connection.read(&mut request).await.unwrap();
        connection
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });

    let url = WebhookUrl::parse(&format!("http://127.0.0.1:{receiver_port}/hook")).unwrap();
    let client = pinned_client(&url, PrivateHosts::AllowedForTestReceiver)
        .await
        .unwrap();
    let request = client.post(url.as_url().clone()).send();
    let response = tokio::select! {
        response = request => response.unwrap(),
        _ = proxy.accept() => panic!("the request went to the proxy"),
    };
    assert_eq!(response.status().as_u16(), 204);
    answer.await.unwrap();

    let reached_proxy = tokio::time::timeout(Duration::from_millis(200), proxy.accept());
    assert!(
        reached_proxy.await.is_err(),
        "the request went to the proxy"
    );
}
