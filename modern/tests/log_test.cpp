#include <core/log.h>

#include <cassert>
#include <sstream>
#include <string>

int main() {
    using idr::log::Logger;

    std::ostringstream err;
    Logger& logger = Logger::global();
    logger.setErrStream(&err);
    logger.clearFile();
    logger.setVerbose(false);

    logger.error("boom");
    logger.info("step");
    logger.debug("hidden");

    assert(err.str().find("ERROR: boom\n") != std::string::npos);
    assert(err.str().find("INFO: step\n") != std::string::npos);
    assert(err.str().find("DEBUG:") == std::string::npos);

    err.str("");
    err.clear();
    logger.setVerbose(true);
    logger.debug("visible");

    assert(err.str() == "DEBUG: visible\n");
    assert(logger.verbose());
    assert(logger.minLevel() == idr::log::Level::Debug);

    return 0;
}
