# 03: FrameCodec - Zero-Copy Binary Frame Parsing

**What to build:** the end-to-end behaviour this ticket makes work, from the user's perspective, not a layer-by-layer implementation list.

Implement zero-copy binary frame encode/decode:
- Frame format (little-endian): `| opcode:u16 | payload_len:u32 | payload:bytes... |`
- `parse_frame(string_view)` → `optional<ParsedFrame>` with `string_view` payload (zero allocation)
- `encode_frame(opcode, payload, buffer, buffer_size)` → bytes written
- Max payload enforcement: 65536 bytes (configurable)
- Incomplete frame detection, oversized payload rejection
- `parse_json_envelope(string_view)` → `optional<json>` for control messages (allocates)
- `build_json_envelope(json)` → compact string for responses

**Blocked by:** 02: SessionData & Core Types

**Status:** ready-for-agent

- [ ] Roundtrip test: encode → parse returns identical opcode and payload
- [ ] Oversized payload (>65536) rejected with error
- [ ] Incomplete frame (truncated) detected and rejected
- [ ] Zero-copy: `ParsedFrame::payload` is `string_view` into original buffer
- [ ] JSON envelope parse/build roundtrip works
- [ ] Unit tests in Catch2 pass
