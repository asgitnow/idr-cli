#include <core/log.h>

#include <fstream>
#include <iostream>
#include <memory>
#include <utility>

namespace idr {
namespace log {

namespace {

std::unique_ptr<std::ofstream> g_ownedFile;

}  // namespace

Logger& Logger::global() {
    static Logger instance;
    return instance;
}

Logger::Logger() : minLevel_(Level::Info), err_(&std::cerr), file_(nullptr) {}

void Logger::setMinLevel(Level level) {
    std::lock_guard<std::mutex> lock(mutex_);
    minLevel_ = level;
}

Level Logger::minLevel() const {
    return minLevel_;
}

void Logger::setVerbose(bool enabled) {
    setMinLevel(enabled ? Level::Debug : Level::Info);
}

bool Logger::verbose() const {
    return minLevel_ >= Level::Debug;
}

void Logger::setFilePath(const std::string& path) {
    std::lock_guard<std::mutex> lock(mutex_);
    g_ownedFile = std::make_unique<std::ofstream>(path, std::ios::app);
    file_ = g_ownedFile->is_open() ? static_cast<std::ostream*>(g_ownedFile.get()) : nullptr;
}

void Logger::clearFile() {
    std::lock_guard<std::mutex> lock(mutex_);
    g_ownedFile.reset();
    file_ = nullptr;
}

void Logger::setErrStream(std::ostream* stream) {
    std::lock_guard<std::mutex> lock(mutex_);
    err_ = stream ? stream : &std::cerr;
}

std::ostream* Logger::errStream() const {
    return err_;
}

bool Logger::enabled(Level level) const {
    return static_cast<int>(level) <= static_cast<int>(minLevel_);
}

void Logger::write(Level level, const char* prefix, const std::string& message) {
    if (!enabled(level)) {
        return;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    if (err_) {
        *err_ << prefix << message << '\n';
    }
    if (file_) {
        *file_ << prefix << message << '\n';
    }
}

void Logger::error(const std::string& message) {
    write(Level::Error, "ERROR: ", message);
}

void Logger::info(const std::string& message) {
    write(Level::Info, "INFO: ", message);
}

void Logger::debug(const std::string& message) {
    write(Level::Debug, "DEBUG: ", message);
}

void setVerbose(bool enabled) {
    Logger::global().setVerbose(enabled);
}

void setFilePath(const std::string& path) {
    Logger::global().setFilePath(path);
}

void clearFile() {
    Logger::global().clearFile();
}

void error(const std::string& message) {
    Logger::global().error(message);
}

void info(const std::string& message) {
    Logger::global().info(message);
}

void debug(const std::string& message) {
    Logger::global().debug(message);
}

}  // namespace log
}  // namespace idr
