# 12: TLS Configuration - Certificates, Ciphers, SNI

**What to build:** the end-to-end behaviour this ticket makes work, from the user's perspective, not a layer-by-layer implementation list.

Implement production TLS configuration:
- Config: `enabled`, `cert_file`, `key_file`, `sni_map` (hostname → cert/key), `min_version` (TLSv1.2), `cipher_suites` (modern: TLS_AES_256_GCM_SHA384, CHACHA20_POLY1305, etc.)
- `SSL_CTX` creation in main thread, shared across workers (read-only after init)
- Load cert/key via `SSL_CTX_use_certificate_file` / `SSL_CTX_use_PrivateKey_file`
- Verify private key matches cert (`SSL_CTX_check_private_key`)
- Set min protocol version: `SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)`
- Set cipher list: modern AEAD ciphers only
- SNI callback: select cert based on servername (if sni_map configured)
- Pass `SSL_CTX*` to uWS App via `getLoop()->setSSLContext(ctx)`
- ALPN: negotiate `http/1.1` for WebSocket upgrade

**Blocked by:** 08: WsServer Core

**Status:** ready-for-agent

- [ ] TLS enabled → WSS connections work
- [ ] Cert/key loaded correctly, private key matches
- [ ] Modern cipher suites negotiated (TLS 1.2/1.3)
- [ ] TLS 1.0/1.1 rejected
- [ ] SNI: multiple certs served based on hostname
- [ ] ALPN: http/1.1 negotiated
- [ ] Integration test: connect via WSS, verify handshake
