// main - Entry point of the WebSocket server.
//
// Usage:
//   ws-server [--config <path>]
//
// The configuration defaults to config/server.json relative to the working
// directory. SIGINT and SIGTERM trigger a graceful shutdown.

#include "config/ConfigLoader.hpp"
#include "server/WsServer.hpp"

#include <spdlog/sinks/basic_file_sink.h>
#include <spdlog/sinks/stdout_color_sinks.h>
#include <spdlog/spdlog.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <string>
#include <thread>

namespace {

/// Set to true by the signal handler to request a graceful shutdown.
std::atomic<bool> g_shutdown_requested{false};

/// The running server, so the signal handler can stop it.
///
/// The pointer is set before the workers start and cleared afterwards; the
// handler only reads it, so no lock is required.
ws::server::WsServer *g_server = nullptr;

extern "C" void handle_signal(int signal) {
    (void)signal;
    g_shutdown_requested.store(true, std::memory_order_release);
}

/// Print the usage text.
void print_usage(const char *program) {
    std::cout << "Usage: " << program << " [--config <path>]\n"
              << "\n"
              << "Options:\n"
              << "  --config <path>  Path to the server configuration file\n"
              << "                  (default: config/server.json)\n"
              << "  --help          Show this message\n";
}

} // namespace

int main(int argc, char **argv) {
    std::string config_path = "config/server.json";

    for (int i = 1; i < argc; ++i) {
        const std::string argument = argv[i];
        if (argument == "--config" && i + 1 < argc) {
            config_path = argv[++i];
        } else if (argument == "--help" || argument == "-h") {
            print_usage(argv[0]);
            return 0;
        } else {
            std::cerr << "Unknown argument: " << argument << "\n\n";
            print_usage(argv[0]);
            return 2;
        }
    }

    ws::server::ServerConfig config;
    try {
        config = ws::config::load_config(config_path);
    } catch (const std::exception &error) {
        std::cerr << "Failed to load configuration: " << error.what() << "\n";
        return 1;
    }

    // Configure the logger.
    try {
        if (config.log_file.empty()) {
            spdlog::set_pattern(config.log_pattern);
            spdlog::set_level(spdlog::level::from_str(config.log_level));
        } else {
            auto logger = spdlog::basic_logger_mt("ws-server", config.log_file);
            logger->set_pattern(config.log_pattern);
            logger->set_level(spdlog::level::from_str(config.log_level));
            spdlog::set_default_logger(logger);
        }
    } catch (const spdlog::spdlog_ex &error) {
        std::cerr << "Failed to configure logging: " << error.what() << "\n";
        return 1;
    }

    spdlog::info("ws-server starting with config {}", config_path);

    ws::server::WsServer server(config);
    g_server = &server;

    // Install the signal handlers.
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);
    std::signal(SIGPIPE, SIG_IGN);

    server.start();

    // Wait until a shutdown is requested.
    while (!g_shutdown_requested.load(std::memory_order_acquire)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    spdlog::info("Shutdown signal received");
    server.shutdown();
    g_server = nullptr;

    spdlog::info("ws-server stopped");
    return 0;
}
