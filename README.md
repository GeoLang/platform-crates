# platform-crates

Token checks and webhook delivery guards shared by the GeoLang services. Route rules, role policy, token issuing, queues and retries stay in each service.

```toml
platform-auth = { git = "https://github.com/GeoLang/platform-crates.git", branch = "master" }
platform-webhook = { git = "https://github.com/GeoLang/platform-crates.git", branch = "master" }
```

## platform-auth

`verify_token` decodes an HS256 token and sorts it into a platform token or a tool token. It refuses an empty `sub`, any `agora_use` or `geolang_use` claim, an unknown `token_use`, and a tool token with a `role` or without a `scope` array of strings. A `token_use`, `agora_use` or `geolang_use` set to `null` counts as present and refuses the token, as in geolang. `decode_token` is the decode step alone, for a claim shape a service defines, such as agora's feed token.

Both use `Validation::default()`, which pins HS256 and requires `exp`. Both refuse any token with an `aud` claim, whatever its type, including `null`. Scoping markers on a platform token go in private claims for that reason. A secret that is empty or only whitespace refuses every token.

`check_signing_secret` is the startup check for a service's secret. It returns `WeakSecret` for a secret that is empty or only whitespace, or shorter than 32 bytes, the HS256 minimum in RFC 7518. The error message names the environment variable the caller passes and never prints the secret.

`verify_token` refuses a non-string `role` or `name`. A missing `role` returns `TokenAuthority::Platform { role: None }`, so a service that needs a role must check for one.

`bearer_token` and `bearer_header_value` need the exact prefix `Bearer `. They do not accept another case and do not trim the token, so sibyl keeps its own header parser.

`auth_middleware` is the whole gate for a service with no role policy:

```rust
let secret = std::env::var_os("ITINERA_JWT_SECRET")
    .map(|secret| secret.into_string().unwrap_or_else(|_| panic!("ITINERA_JWT_SECRET must be UTF-8")));
let router = router.layer(axum::middleware::from_fn_with_state(
    platform_auth::TokenGate::new(secret),
    platform_auth::auth_middleware,
));
```

`std::env::var(...).ok()` turns a secret that is set but not UTF-8 into `None`, which turns the gate off. With no secret every request passes. With a secret, `/health`, `/healthz`, `/readyz` and `/metrics` stay open and every other path needs a valid platform token with a string `role`. `TokenGate::new` takes the secret when the router is built, so changing the secret needs a restart.

jsonwebtoken runs on the `aws_lc_rs` backend because `rust_crypto` pulls `rsa` (RUSTSEC-2023-0071). A service build needs a C compiler for `aws-lc-sys`. `platform-auth` turns on the `aws-lc-rs` `prebuilt-nasm` feature, so [x86-64 Windows](https://aws.github.io/aws-lc-rs/requirements/windows.html) needs no NASM install.

## platform-webhook

`signature` is the `sha256=<hex>` HMAC-SHA256 of a body. `WebhookUrl::parse` accepts http and https only. `check_webhook_registration` refuses a host that resolves to a private address and lets an unresolvable host through for delivery to refuse. `pinned_client` resolves the host once more, refuses it when no public address exists, and builds a client pinned to the public address, with no redirects, no proxy and a 10 second timeout. Build a new client for each attempt.

Refused ranges: loopback, RFC 1918, link-local including the 169.254.169.254 metadata address, 100.64.0.0/10, 0.0.0.0/8, 240.0.0.0/4, 192.0.0.0/24 including 192.0.0.192, the documentation ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24, the 6to4 relay 192.88.99.0/24, the benchmarking range 198.18.0.0/15, multicast, fc00::/7 including fd00:ec2::254, fe80::/10, fec0::/10, 64:ff9b:1::/48, the documentation ranges 2001:db8::/32 and 3fff::/20, `::`, and the IPv4-mapped, IPv4-compatible, NAT64 `64:ff9b::/96`, 6to4 `2002::/16` and Teredo `2001::/32` client form of each IPv4 range.

`PrivateHosts::AllowedForTestReceiver` turns the address check and the pin off. The enum has no default and no parser, so a binary only gets there by naming the variant in code. agora names it only in a test. ptolemy and tiletopia also pass it in a running service, when `PTOLEMY_WEBHOOK_ALLOW_PRIVATE_HOSTS=true` or `TILETOPIA_WEBHOOK_ALLOW_PRIVATE_HOSTS=true`, for a receiver on a local network. With either setting, any caller allowed to create a subscription can make the service post to loopback, private and metadata addresses.

The crate turns on no reqwest TLS feature. A service depends on reqwest 0.13 with the `rustls` feature. On any other reqwest version the feature does not reach this crate, and every https webhook fails with `invalid URL, scheme is not http`. reqwest 0.13 reads the root certificates from the system, so a Debian image needs the `ca-certificates` package.
