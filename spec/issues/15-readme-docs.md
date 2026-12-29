# 15: README & Documentation

**What to build:** the end-to-end behaviour this ticket makes work, from the user's perspective, not a layer-by-layer implementation list.

Create comprehensive README.md with:
- Project overview and feature list
- Prerequisites (CMake 3.25+, C++20 compiler, vcpkg)
- Build instructions: vcpkg install, cmake configure, cmake build
- Run instructions: default config, custom config path
- Configuration reference: all server.json fields explained
- Protocol documentation: binary frame format, system opcodes, JSON envelope, channel naming
- Architecture notes: thread model, zero-copy hot path, SessionData, cross-thread dispatch
- Test instructions: unit tests (Catch2), integration tests (Python)
- License (MIT)

**Blocked by:** 01 (for build instructions), 13, 14 (for test instructions)

**Status:** ready-for-agent

- [ ] README.md exists at project root
- [ ] Build instructions work on fresh machine
- [ ] Run instructions start server successfully
- [ ] Config reference matches server.json schema
- [ ] Protocol docs match FrameCodec + MessageRouter implementation
- [ ] Architecture notes accurate
- [ ] Test commands documented and work
