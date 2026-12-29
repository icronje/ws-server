# 13: Unit Tests - Catch2 Test Suite

**What to build:** the end-to-end behaviour this ticket makes work, from the user's perspective, not a layer-by-layer implementation list.

Implement comprehensive unit tests using Catch2:
- **FrameCodec**: encode/decode roundtrip, oversized payload rejection, incomplete frame detection, JSON envelope parse/build
- **RateLimiter**: init with burst, burst exhaustion, refill over time, configurable params, reset
- **MessageRouter**: register handler → route calls it, unknown opcode returns false, handler receives correct args
- **SessionData**: trivial copyable, standard layout, size ≤ 256 bytes
- **AuthVerifier**: token extraction priority (header > protocol > query), JWT claim validation (exp, nbf, iss, aud, skew), JWKS key lookup
- **FNV1a64**: same input → same hash, different input → different hash
- All tests in `tests/integration_test.cpp`, built as `ws-server-tests` target
- CI runs tests on every build

**Blocked by:** 02, 03, 04, 05, 06

**Status:** ready-for-agent

- [ ] `cmake --build build --target ws-server-tests` builds test binary
- [ ] `./build/ws-server-tests` runs all tests, exits 0 on success
- [ ] FrameCodec: roundtrip, oversized, incomplete, JSON
- [ ] RateLimiter: burst, refill, config
- [ ] MessageRouter: dispatch, unknown
- [ ] SessionData: layout asserts
- [ ] AuthVerifier: extraction, claims, JWKS
- [ ] All tests pass with `-std=c++20 -Wall -Wextra -Werror`
