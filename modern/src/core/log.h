#pragma once

// Leveled logging for idr-modern (stderr + optional file). Legacy CLI uses ERROR:/INFO: prefixes.

#include <mutex>
#include <ostream>
#include <string>

namespace idr {
namespace log {

enum class Level { Error, Info, Debug };

class Logger {
public:
    static Logger& global();

    void setMinLevel(Level level);
    Level minLevel() const;

    void setVerbose(bool enabled);
    bool verbose() const;

    void setFilePath(const std::string& path);
    void clearFile();

    void error(const std::string& message);
    void info(const std::string& message);
    void debug(const std::string& message);

    void setErrStream(std::ostream* stream);
    std::ostream* errStream() const;

private:
    Logger();

    void write(Level level, const char* prefix, const std::string& message);
    bool enabled(Level level) const;

    Level minLevel_;
    std::ostream* err_;
    std::ostream* file_;
    std::mutex mutex_;
};

void setVerbose(bool enabled);
void setFilePath(const std::string& path);
void clearFile();

void error(const std::string& message);
void info(const std::string& message);
void debug(const std::string& message);

}  // namespace log
}  // namespace idr
