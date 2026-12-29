# 01: Project Structure & Build System (CMake + vcpkg)

**What to build:** the end-to-end behaviour this ticket makes work, from the user's perspective, not a layer-by-layer implementation list.

Set up the complete project structure with CMake 3.25+ and vcpkg manifest for reproducible builds:
- Directory layout matching spec (`src/server`, `src/protocol`, `src/security`, `src/handlers`, `tests`, `config`)
- `CMakeLists.txt` with C++20, strict warnings (`-Wall -Wextra -Werror -Wpedantic`), vcpkg integration
- `vcpkg.json` with dependencies: `uwebsockets>=20`, `nlohmann-json`, `spdlog`, `openssl`, `catch2`
- `config/server.json` with all configurable parameters (port, TLS, auth, rate limit, backpressure, logging)
- README.md with build/run commands
- Generate `compile_commands.json` for clangd

**Blocked by:** None (can start immediately)

**Status:** ready-for-agent

- [ ] `cmake -B build -DCMAKE_TOOLCHAIN_FILE=$VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake .` configures successfully
- [ ] `cmake --build build --config Release` compiles cleanly with zero warnings
- [ ] `./build/ws-server` starts server (or shows usage)
- [ ] `compile_commands.json` generated in build directory
- [ ] All dependencies resolved via vcpkg (no system packages required)
