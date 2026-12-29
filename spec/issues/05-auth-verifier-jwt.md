# 05: AuthVerifier - JWT/HMAC on Upgrade

**What to build:** the end-to-end behaviour this ticket makes work, from the user's perspective, not a layer-by-layer implementation list.

Implement authentication during HTTP Upgrade handshake:
- Config: JWT RS256 (with JWKS URL + cache TTL), JWT HS256, or HMAC-SHA256
- Token sources (priority): `Authorization: Bearer` > `Sec-WebSocket-Protocol` > `?token=` query
- `verify_upgrade(auth_header, ws_protocol, query_token)` → `AuthResult` (valid, account_id, permissions_bitmask, error)
- JWT validation: signature (RS256 via JWKS / HS256 via secret), claims (exp required, nbf, iss, aud, clock skew 30s)
- Required claims configurable (default: exp, sub)
- JWKS cache with TTL (default 300s), refresh on key rotation
- On success: return `account_id` (from `sub` claim, hashed if string) and `permissions_bitmask` (from `permissions` claim or `scope` string mapping)
- On failure: error message for 401/403 response

**Blocked by:** 02: SessionData & Core Types

**Status:** ready-for-agent

- [ ] Token extraction priority: header > protocol > query
- [ ] Valid JWT RS256 → AuthResult.valid=true with account_id, permissions
- [ ] Expired token → AuthResult.valid=false, error="Token expired"
- [ ] Invalid signature → AuthResult.valid=false, error="Invalid signature"
- [ ] Missing required claim (exp) → AuthResult.valid=false
- [ ] Clock skew tolerance respected
- [ ] JWKS cache refresh works (integration test with mock JWKS)
- [ ] Unit tests for extraction, validation, claims pass
