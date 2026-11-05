use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use reqwest::{Client, Url};
use sha2::Sha256;

pub fn signature(secret: &str, body: &[u8]) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateHosts {
    Refused,
    AllowedForTestReceiver,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebhookUrlError {
    NotAUrl,
    UnsupportedScheme,
    DoesNotResolve,
    InsidePlatformNetwork,
    ClientBuildFailed,
}

impl std::fmt::Display for WebhookUrlError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::NotAUrl => "webhook url is not a url",
            Self::UnsupportedScheme => "webhook url must be http or https",
            Self::DoesNotResolve => "webhook host does not resolve",
            Self::InsidePlatformNetwork => "webhook host is inside the platform network",
            Self::ClientBuildFailed => "could not build the webhook client",
        })
    }
}

impl std::error::Error for WebhookUrlError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookUrl(Url);

impl WebhookUrl {
    pub fn parse(url: &str) -> Result<Self, WebhookUrlError> {
        let parsed = Url::parse(url).map_err(|_| WebhookUrlError::NotAUrl)?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(WebhookUrlError::UnsupportedScheme);
        }
        Ok(Self(parsed))
    }

    pub fn as_url(&self) -> &Url {
        &self.0
    }
}

pub async fn check_webhook_registration(
    url: &WebhookUrl,
    private_hosts: PrivateHosts,
) -> Result<(), WebhookUrlError> {
    if private_hosts == PrivateHosts::AllowedForTestReceiver {
        return Ok(());
    }
    let Ok(addresses) = resolve(url).await else {
        return Ok(());
    };
    if addresses.iter().all(|address| is_public(address.ip())) {
        Ok(())
    } else {
        Err(WebhookUrlError::InsidePlatformNetwork)
    }
}

fn named_host(url: &Url) -> Option<&str> {
    let host = url.host_str()?;
    (!host.starts_with('[') && host.parse::<IpAddr>().is_err()).then_some(host)
}

fn delivery_client(
    url: &Url,
    pinned_address: Option<SocketAddr>,
) -> Result<Client, WebhookUrlError> {
    let mut builder = Client::builder()
        .timeout(Duration::from_secs(10))
        // reqwest reads HTTP_PROXY by default, and a proxy does its own name lookup past the pin
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none());

    if let (Some(domain), Some(address)) = (named_host(url), pinned_address) {
        builder = builder.resolve(domain, address);
    }

    builder
        .build()
        .map_err(|_| WebhookUrlError::ClientBuildFailed)
}

pub async fn pinned_client(
    url: &WebhookUrl,
    private_hosts: PrivateHosts,
) -> Result<Client, WebhookUrlError> {
    if private_hosts == PrivateHosts::AllowedForTestReceiver {
        return delivery_client(url.as_url(), None);
    }
    let addresses = resolve(url).await?;
    let Some(address) = addresses
        .iter()
        .copied()
        .find(|address| is_public(address.ip()))
    else {
        return Err(WebhookUrlError::InsidePlatformNetwork);
    };
    delivery_client(url.as_url(), Some(address))
}

async fn resolve(url: &WebhookUrl) -> Result<Vec<SocketAddr>, WebhookUrlError> {
    let url = url.as_url();
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
        return Err(WebhookUrlError::DoesNotResolve);
    };
    let bare = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(address) = bare.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(address, port)]);
    }
    let resolved = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| WebhookUrlError::DoesNotResolve)?;
    let addresses: Vec<SocketAddr> = resolved.collect();
    if addresses.is_empty() {
        return Err(WebhookUrlError::DoesNotResolve);
    }
    Ok(addresses)
}

fn embedded_ipv4(address: Ipv6Addr) -> Option<Ipv4Addr> {
    match address.octets() {
        // nat64 64:ff9b::/96 carries the ipv4 address in the last four bytes
        [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, a, b, c, d] => {
            Some(Ipv4Addr::new(a, b, c, d))
        }
        // 6to4 2002::/16 carries the ipv4 address in bytes two to five
        [0x20, 0x02, a, b, c, d, ..] => Some(Ipv4Addr::new(a, b, c, d)),
        // teredo 2001::/32 carries the client ipv4 address in the last four bytes with every bit flipped
        [0x20, 0x01, 0, 0, .., a, b, c, d] => Some(Ipv4Addr::new(!a, !b, !c, !d)),
        _ => address.to_ipv4(),
    }
}

fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => is_public_v4(address),
        IpAddr::V6(address) => match embedded_ipv4(address) {
            Some(embedded) => is_public_v4(embedded),
            None => is_public_v6(address),
        },
    }
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    let [first, second, third, _] = address.octets();
    let shared = first == 100 && (64..128).contains(&second);
    let this_network = first == 0;
    let reserved = first >= 240;
    let protocol_assignments = [first, second, third] == [192, 0, 0];
    let six_to_four_relay = [first, second, third] == [192, 88, 99];
    let benchmarking = first == 198 && (second & 0xfe) == 18;
    !(address.is_loopback()
        || address.is_private()
        || address.is_link_local()
        || address.is_multicast()
        || address.is_documentation()
        || shared
        || this_network
        || reserved
        || protocol_assignments
        || six_to_four_relay
        || benchmarking)
}

fn is_public_v6(address: Ipv6Addr) -> bool {
    let [first, second, third, ..] = address.segments();
    let site_local = (first & 0xffc0) == 0xfec0;
    // rfc 8215 lets each network choose where the ipv4 address sits inside 64:ff9b:1::/48
    let nat64_local_use = first == 0x64 && second == 0xff9b && third == 1;
    let documentation =
        (first == 0x2001 && second == 0xdb8) || (first == 0x3fff && second < 0x1000);
    !(address.is_loopback()
        || address.is_unspecified()
        || address.is_multicast()
        || address.is_unique_local()
        || address.is_unicast_link_local()
        || site_local
        || nat64_local_use
        || documentation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn webhook_url(text: &str) -> WebhookUrl {
        WebhookUrl::parse(text).unwrap()
    }

    #[test]
    fn the_platforms_own_network_is_not_public() {
        for inside in [
            "127.0.0.1",
            "127.9.9.9",
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.7",
            "172.16.4.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "169.254.170.2",
            "100.64.0.1",
            "100.100.100.200",
            "100.127.255.255",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "192.0.0.1",
            "192.0.0.192",
            "192.0.2.1",
            "198.51.100.7",
            "203.0.113.9",
            "192.88.99.1",
            "198.18.0.1",
            "198.19.255.255",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fd00:ec2::254",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.7",
            "::ffff:169.254.169.254",
            "2001:db8::1",
            "2001:db8:ffff::1",
            "3fff::1",
            "3fff:fff::1",
        ] {
            assert!(!is_public(address(inside)), "{inside}");
        }
    }

    #[test]
    fn an_address_out_on_the_internet_is_public() {
        for outside in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "172.32.0.1",
            "100.128.0.1",
            "99.255.255.255",
            "192.0.1.1",
            "192.88.98.1",
            "198.17.255.255",
            "198.20.0.1",
            "203.0.114.1",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_public(address(outside)), "{outside}");
        }
    }

    #[test]
    fn ipv6_forms_of_a_private_ipv4_address_are_not_public() {
        for inside in [
            "64:ff9b::a9fe:a9fe",
            "64:ff9b::127.0.0.1",
            "64:ff9b::10.0.0.7",
            "64:ff9b::100.64.0.1",
            "2002:a9fe:a9fe::",
            "2002:7f00:1::1",
            "2002:a00:7:1::1",
            "2001:0:4136:e378:8000:63bf:5601:5601",
            "2001:0:4136:e378:8000:63bf:80ff:fffe",
            "::127.0.0.1",
            "::169.254.169.254",
            "::10.0.0.7",
            "::ffff:192.0.0.192",
            "64:ff9b::c000:c0",
            "2002:c000:c0::",
            "64:ff9b::198.18.0.1",
            "::ffff:203.0.113.9",
        ] {
            assert!(!is_public(address(inside)), "{inside}");
        }
    }

    #[test]
    fn ipv6_forms_of_a_public_ipv4_address_are_public() {
        for outside in [
            "64:ff9b::8.8.8.8",
            "2002:808:808::1",
            "2001:0:4136:e378:8000:63bf:f7f7:f7f7",
            "::ffff:1.1.1.1",
        ] {
            assert!(is_public(address(outside)), "{outside}");
        }
    }

    #[test]
    fn site_local_and_nat64_local_use_are_not_public() {
        for inside in [
            "fec0::1",
            "feff:ffff::1",
            "64:ff9b:1::808:808",
            "64:ff9b:1:ffff::a9fe:a9fe",
        ] {
            assert!(!is_public(address(inside)), "{inside}");
        }
    }

    #[test]
    fn the_signature_is_hmac_sha256_over_the_body() {
        let signed = signature("secret", b"body");
        assert_eq!(signed.len(), "sha256=".len() + 64);
        assert!(signed.starts_with("sha256="));
        assert_ne!(signature("other", b"body"), signed);
        assert_ne!(signature("secret", b"other body"), signed);
    }

    #[test]
    fn the_signature_matches_tiletopias_vector() {
        assert_eq!(
            signature("secret", b"payload"),
            "sha256=b82fcb791acec57859b989b430a826488ce2e479fdf92326bd0a2e8375a42ba4"
        );
    }

    #[test]
    fn the_signature_matches_ptolemys_vector() {
        // digests with a byte below 0x10 change when a hex encoder drops the zero pad
        assert_eq!(
            signature("ptolemy webhook golden secret", br#"{"event":"golden"}"#),
            "sha256=0eb8a80f1ebdca22ca35b7d6d1687a05a0f03dda1db87ddd7788142b730a4286"
        );
    }

    #[test]
    fn only_http_and_https_urls_parse() {
        assert!(WebhookUrl::parse("https://example.test/hook").is_ok());
        assert!(WebhookUrl::parse("http://127.0.0.1:9000/hook").is_ok());
        for url in [
            "file:///etc/passwd",
            "ftp://example.test/hook",
            "gopher://example.test",
            "javascript:alert(1)",
            "data:text/plain,hi",
        ] {
            assert_eq!(
                WebhookUrl::parse(url),
                Err(WebhookUrlError::UnsupportedScheme),
                "{url}"
            );
        }
        for url in ["not a url", "", "example.test/hook", "http://"] {
            assert_eq!(
                WebhookUrl::parse(url),
                Err(WebhookUrlError::NotAUrl),
                "{url}"
            );
        }
    }

    #[tokio::test]
    async fn a_url_naming_an_address_resolves_to_itself() {
        assert_eq!(
            resolve(&webhook_url("http://10.0.0.7:9000/hook"))
                .await
                .unwrap(),
            vec![SocketAddr::new(address("10.0.0.7"), 9000)]
        );
        assert_eq!(
            resolve(&webhook_url("https://[::1]/hook")).await.unwrap(),
            vec![SocketAddr::new(address("::1"), 443)]
        );
    }

    #[tokio::test]
    async fn a_private_url_is_refused_at_registration_and_at_delivery() {
        for url in [
            "http://127.0.0.1:9000/hook",
            "http://[::1]:9000/hook",
            "https://10.0.0.7/hook",
            "http://169.254.169.254/latest/meta-data/",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://[64:ff9b::a9fe:a9fe]/latest/meta-data/",
            "http://[2002:a9fe:a9fe::]/latest/meta-data/",
            // url normalises these two spellings to 127.0.0.1
            "http://2130706433/hook",
            "http://0x7f.1/hook",
            "http://localhost:9000/hook",
        ] {
            let url = webhook_url(url);
            assert_eq!(
                check_webhook_registration(&url, PrivateHosts::Refused).await,
                Err(WebhookUrlError::InsidePlatformNetwork),
                "{url:?}"
            );
            assert_eq!(
                pinned_client(&url, PrivateHosts::Refused)
                    .await
                    .unwrap_err(),
                WebhookUrlError::InsidePlatformNetwork,
                "{url:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_public_address_gets_a_client() {
        let url = webhook_url("http://8.8.8.8/hook");
        assert_eq!(
            check_webhook_registration(&url, PrivateHosts::Refused).await,
            Ok(())
        );
        assert!(pinned_client(&url, PrivateHosts::Refused).await.is_ok());
    }

    #[tokio::test]
    async fn a_pinned_name_connects_to_the_pinned_address_without_a_lookup() {
        let receiver = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let receiver_address = receiver.local_addr().unwrap();
        let answer = tokio::spawn(async move {
            let (mut connection, _) = receiver.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let length = connection.read(&mut request).await.unwrap();
            connection
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            String::from_utf8_lossy(&request[..length]).to_ascii_lowercase()
        });

        let url = webhook_url(&format!(
            "http://receiver.invalid:{}/hook",
            receiver_address.port()
        ));
        let client = delivery_client(url.as_url(), Some(receiver_address)).unwrap();
        let response = client.post(url.as_url().clone()).send().await.unwrap();
        assert_eq!(response.status().as_u16(), 204);
        let request = answer.await.unwrap();
        assert!(request.contains("host: receiver.invalid"), "{request}");
    }

    #[tokio::test]
    async fn a_host_that_does_not_resolve_is_left_to_the_delivery() {
        let url = webhook_url("https://nothing.invalid/hook");
        assert_eq!(
            check_webhook_registration(&url, PrivateHosts::Refused).await,
            Ok(())
        );
        assert_eq!(
            pinned_client(&url, PrivateHosts::Refused)
                .await
                .unwrap_err(),
            WebhookUrlError::DoesNotResolve
        );
    }

    #[tokio::test]
    async fn the_test_receiver_setting_reaches_a_loopback_port_and_stops_at_a_redirect() {
        let redirect_target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect_target_port = redirect_target.local_addr().unwrap().port();
        let receiver = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let receiver_port = receiver.local_addr().unwrap().port();
        let answer = tokio::spawn(async move {
            let (mut connection, _) = receiver.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = connection.read(&mut request).await.unwrap();
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{redirect_target_port}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            connection.write_all(response.as_bytes()).await.unwrap();
        });

        let url = webhook_url(&format!("http://127.0.0.1:{receiver_port}/hook"));
        assert_eq!(
            check_webhook_registration(&url, PrivateHosts::AllowedForTestReceiver).await,
            Ok(())
        );
        let client = pinned_client(&url, PrivateHosts::AllowedForTestReceiver)
            .await
            .unwrap();
        let response = client.post(url.as_url().clone()).send().await.unwrap();
        assert_eq!(response.status().as_u16(), 302);
        answer.await.unwrap();

        let followed = tokio::time::timeout(Duration::from_millis(200), redirect_target.accept());
        assert!(followed.await.is_err(), "the client followed the redirect");
    }

    #[test]
    fn errors_name_the_refusal() {
        assert_eq!(
            WebhookUrlError::InsidePlatformNetwork.to_string(),
            "webhook host is inside the platform network"
        );
        assert_eq!(
            WebhookUrlError::UnsupportedScheme.to_string(),
            "webhook url must be http or https"
        );
    }
}
