#include "FrameCodec.hpp"

#include <cstring>

namespace ws::protocol {

namespace {

/// Read a little-endian u16 from a byte pointer.
constexpr std::uint16_t read_u16_le(const unsigned char *p) noexcept {
    return static_cast<std::uint16_t>(static_cast<std::uint16_t>(p[0]) |
                                      (static_cast<std::uint16_t>(p[1]) << 8));
}

/// Read a little-endian u32 from a byte pointer.
constexpr std::uint32_t read_u32_le(const unsigned char *p) noexcept {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

/// Write a little-endian u16 into a byte pointer.
inline void write_u16_le(unsigned char *p, std::uint16_t value) noexcept {
    p[0] = static_cast<unsigned char>(value & 0xFFU);
    p[1] = static_cast<unsigned char>((value >> 8) & 0xFFU);
}

/// Write a little-endian u32 into a byte pointer.
inline void write_u32_le(unsigned char *p, std::uint32_t value) noexcept {
    p[0] = static_cast<unsigned char>(value & 0xFFU);
    p[1] = static_cast<unsigned char>((value >> 8) & 0xFFU);
    p[2] = static_cast<unsigned char>((value >> 16) & 0xFFU);
    p[3] = static_cast<unsigned char>((value >> 24) & 0xFFU);
}

} // namespace

std::optional<ParsedFrame> FrameCodec::parse_frame(std::string_view buffer) const noexcept {
    if (buffer.size() < kFrameHeaderSize) {
        return std::nullopt;
    }

    const auto *bytes = reinterpret_cast<const unsigned char *>(buffer.data());
    const std::uint16_t opcode = read_u16_le(bytes);
    const std::uint32_t payload_len = read_u32_le(bytes + 2);

    if (payload_len > max_payload_bytes_) {
        return std::nullopt;
    }

    if (buffer.size() - kFrameHeaderSize < payload_len) {
        return std::nullopt;
    }

    ParsedFrame frame;
    frame.opcode = opcode;
    frame.payload = buffer.substr(kFrameHeaderSize, payload_len);
    return frame;
}

std::optional<std::size_t> FrameCodec::encode_frame(std::uint16_t opcode,
                                                     std::string_view payload,
                                                     char *buffer,
                                                     std::size_t buffer_size) const noexcept {
    if (payload.size() > max_payload_bytes_) {
        return std::nullopt;
    }

    const std::size_t total = frame_size(payload.size());
    if (buffer == nullptr || buffer_size < total) {
        return std::nullopt;
    }

    auto *bytes = reinterpret_cast<unsigned char *>(buffer);
    write_u16_le(bytes, opcode);
    write_u32_le(bytes + 2, static_cast<std::uint32_t>(payload.size()));
    if (!payload.empty()) {
        std::memcpy(bytes + kFrameHeaderSize, payload.data(), payload.size());
    }

    return total;
}

} // namespace ws::protocol
