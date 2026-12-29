// FrameCodec - Zero-copy binary frame encoding and decoding.
//
// Wire format (little-endian):
//
//     | opcode:u16 | payload_len:u32 | payload:bytes... |
//
// parse_frame() returns a string_view into the caller's buffer, so parsing a
// frame performs no allocation. Only the JSON envelope helpers allocate,
// because a JSON document cannot be represented as a view.

#ifndef WS_SERVER_PROTOCOL_FRAME_CODEC_HPP
#define WS_SERVER_PROTOCOL_FRAME_CODEC_HPP

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

namespace ws::protocol {

/// Size of the fixed frame header: opcode (u16) + payload length (u32).
inline constexpr std::size_t kFrameHeaderSize = 6;

/// Default maximum payload accepted or produced by the codec.
inline constexpr std::uint32_t kDefaultMaxPayloadBytes = 65536;

/// A parsed frame. `payload` points into the buffer passed to parse_frame().
struct ParsedFrame {
    std::uint16_t opcode = 0;
    std::string_view payload;
};

/// Outcome of an encode attempt.
enum class EncodeStatus {
    Ok,
    BufferTooSmall,
    PayloadTooLarge,
};

/// Zero-copy frame codec.
///
/// The codec is stateless: all state lives in the arguments. It is therefore
/// safe to use from any thread as long as the buffers passed in are not
/// concurrently mutated.
class FrameCodec {
public:
    /// Construct a codec with an explicit maximum payload size.
    explicit FrameCodec(std::uint32_t max_payload_bytes = kDefaultMaxPayloadBytes) noexcept
        : max_payload_bytes_(max_payload_bytes) {}

    /// Maximum payload size accepted by this codec.
    std::uint32_t max_payload_bytes() const noexcept { return max_payload_bytes_; }

    /// Parse a frame from `buffer`.
    ///
    /// Returns std::nullopt when the buffer holds an incomplete frame or a
    /// payload larger than the configured maximum. On success the returned
    /// ParsedFrame::payload is a view into `buffer`; no memory is copied.
    std::optional<ParsedFrame> parse_frame(std::string_view buffer) const noexcept;

    /// Encode a frame into `buffer`.
    ///
    /// Returns the number of bytes written, or std::nullopt if the payload is
    /// too large or the buffer is too small to hold the frame.
    std::optional<std::size_t> encode_frame(std::uint16_t opcode,
                                             std::string_view payload,
                                             char *buffer,
                                             std::size_t buffer_size) const noexcept;

    /// Number of bytes a frame with the given payload size would occupy.
    static constexpr std::size_t frame_size(std::size_t payload_size) noexcept {
        return kFrameHeaderSize + payload_size;
    }

private:
    std::uint32_t max_payload_bytes_;
};

} // namespace ws::protocol

#endif // WS_SERVER_PROTOCOL_FRAME_CODEC_HPP
