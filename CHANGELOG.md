# Changelog

## 2026-12-22

- `platform-auth` moves to jsonwebtoken 12.
- `platform-webhook` moves to reqwest 0.13. A service has to move to reqwest 0.13 with the `rustls` feature in the same update, or its https webhooks fail.

## 2026-11-05

- `platform-auth` adds `check_signing_secret` and `WeakSecret`. A service calls it when it reads its secret at startup, so a secret that is empty, only whitespace or under 32 bytes stops the service with an error naming the environment variable, where before every token got 401.

## 2026-11-04

- First version. `platform-auth` has HS256 token decoding, the platform and tool token rules, bearer header and websocket subprotocol parsing, and the axum middleware shared by fenestra, geokode and itinera. `platform-webhook` has the `sha256=<hex>` signature and the outbound URL guard taken from agora.
- A service that moves onto these crates changes in these ways. fenestra, geokode and itinera accept a string `role` beside an unknown or non-string `token_use`, and `verify_token` refuses that token. Those three also read the secret on every request, and `TokenGate::new` fixes it at router build. They move from jsonwebtoken 9 to `aws-lc-sys`, which needs a C compiler. `platform-auth` turns on `aws-lc-rs/prebuilt-nasm`, so x86-64 Windows builds need no NASM. ptolemy's webhook client had a 10 second timeout and nothing else. `pinned_client` adds the private address refusal, no redirects and no proxy, and `WebhookUrl::parse` and `check_webhook_registration` add refusals at subscription. agora's client also gains `.no_proxy()`, and its registration refusal changes from `webhook url resolves inside the platform network` to `webhook host is inside the platform network`.
- CI and Renovate config are added: `.github/workflows/ci.yml` calls the reusable `rust-ci.yml`.
- `platform-webhook` refuses the IPv4 address inside NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, Teredo `2001::/32` (the client address) and IPv4-compatible `::/96` addresses when that address is private, so `64:ff9b::a9fe:a9fe` no longer reaches 169.254.169.254. It also refuses site-local `fec0::/10` and the NAT64 local-use prefix `64:ff9b:1::/48`.
- `platform-webhook` refuses 192.0.0.0/24 (including 192.0.0.192), the documentation ranges 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32 and 3fff::/20, the 6to4 relay 192.88.99.0/24 and the benchmarking range 198.18.0.0/15, and the IPv6 forms of those IPv4 ranges.
- `decode_token` and `verify_token` refuse a token with an `aud` claim of any type, including a number, an object, a mixed array and `null`, which jsonwebtoken lets through.
- `verify_token` refuses a token whose `token_use`, `agora_use` or `geolang_use` is `null`, matching geolang.
- A secret that is only whitespace refuses every token, the same as an empty secret.
- The README middleware example fails at startup on a secret that is not UTF-8, where `std::env::var(...).ok()` turns the gate off.
