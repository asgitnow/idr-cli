#include "cli/cli_shared.h"

#include <core/log.h>

#include <iostream>
#include <string_view>
#include <vector>

#ifndef IDR_VERSION
#define IDR_VERSION "0.0.0"
#endif

namespace {

void print_version() {
    std::cout << "idr-cli " IDR_VERSION << '\n';
}

bool parseFileOptions(int argc, char* argv[], int* i, idr::cli::FileOptions* opts) {
    const std::string_view arg{argv[*i]};
    if (arg == "--version" && *i + 1 < argc) {
        try {
            opts->delphi_version = std::stoi(argv[++(*i)]);
        } catch (...) {
            idr::log::error("invalid --version value");
            return false;
        }
        return true;
    }
    if (arg == "--kb" && *i + 1 < argc) {
        opts->kb_path = argv[++(*i)];
        return true;
    }
    if (arg == "--kb-dir" && *i + 1 < argc) {
        opts->kb_dir = argv[++(*i)];
        return true;
    }
    if (arg == "--out" && *i + 1 < argc) {
        opts->out_dir = argv[++(*i)];
        return true;
    }
    return false;
}

int runHelpCommand(int argc, char* argv[]) {
    if (argc >= 3) {
        const std::string_view topic{argv[2]};
        if (topic == "analyze") {
            idr::cli::printAnalyzeHelp();
            return 0;
        }
        if (topic == "info") {
            idr::cli::printInfoHelp();
            return 0;
        }
        if (topic == "export") {
            idr::cli::printExportHelp();
            return 0;
        }
    }
    idr::cli::printMainHelp();
    return 0;
}

int runAnalyzeCommand(int argc, char* argv[]) {
    idr::cli::AnalyzeOptions opts{};
    if (argc >= 3 && argv[2][0] != '-') {
        opts.input_file = argv[2];
    }

    for (int i = 3; i < argc; ++i) {
        const std::string_view arg{argv[i]};
        if (arg == "--help" || arg == "-h") {
            idr::cli::printAnalyzeHelp();
            return 0;
        }
        if (arg == "--steps" && i + 1 < argc) {
            if (!idr::cli::parseAnalyzeStepOption(argv[++i], &opts)) {
                idr::log::error("invalid --steps (expected e.g. 1-19)");
                return 1;
            }
            continue;
        }
        if (parseFileOptions(argc, argv, &i, &opts)) {
            continue;
        }
        idr::log::error(std::string("unknown analyze option: ") + std::string(arg));
        return 1;
    }

    return idr::cli::runAnalyze(opts);
}

int runInfoCommand(int argc, char* argv[]) {
    idr::cli::FileOptions opts{};
    bool quick = false;

    if (argc >= 3 && argv[2][0] != '-') {
        opts.input_file = argv[2];
    }

    for (int i = 3; i < argc; ++i) {
        const std::string_view arg{argv[i]};
        if (arg == "--help" || arg == "-h") {
            idr::cli::printInfoHelp();
            return 0;
        }
        if (arg == "--quick") {
            quick = true;
            continue;
        }
        if (parseFileOptions(argc, argv, &i, &opts)) {
            continue;
        }
        idr::log::error(std::string("unknown info option: ") + std::string(arg));
        return 1;
    }

    return idr::cli::runInfo(opts, quick);
}

int runExportCommand(int argc, char* argv[]) {
    idr::cli::ExportOptions opts{};

    if (argc >= 3 && argv[2][0] != '-') {
        opts.input_file = argv[2];
    }

    for (int i = 3; i < argc; ++i) {
        const std::string_view arg{argv[i]};
        if (arg == "--help" || arg == "-h") {
            idr::cli::printExportHelp();
            return 0;
        }
        if (arg == "--format" && i + 1 < argc) {
            opts.format = argv[++i];
            if (!idr::cli::parseExportFormats(opts.format, &opts)) {
                idr::log::error("invalid --format (expected lst, idc, pas, idp, or all)");
                return 1;
            }
            continue;
        }
        if (parseFileOptions(argc, argv, &i, &opts)) {
            continue;
        }
        idr::log::error(std::string("unknown export option: ") + std::string(arg));
        return 1;
    }

    return idr::cli::runExport(opts);
}

int dispatchCommand(int argc, char* argv[]) {
    const std::string_view cmd{argv[1]};
    if (cmd == "analyze") {
        return runAnalyzeCommand(argc, argv);
    }
    if (cmd == "info") {
        return runInfoCommand(argc, argv);
    }
    if (cmd == "export") {
        return runExportCommand(argc, argv);
    }
    if (cmd == "help") {
        return runHelpCommand(argc, argv);
    }
    if (cmd == "version") {
        print_version();
        return 0;
    }

    idr::log::error(std::string("unknown command: ") + std::string(cmd));
    idr::cli::printMainHelp();
    return 1;
}

}  // namespace

int main(int argc, char* argv[]) {
    idr::cli::GlobalOptions global{};

    if (argc == 1) {
        std::cerr << "idr-cli: no command specified (try --help)\n";
        return 1;
    }

    int cmd_index = -1;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg{argv[i]};
        if (arg == "--version" || arg == "-V") {
            print_version();
            return 0;
        }
        if (arg == "--help" || arg == "-h") {
            idr::cli::printMainHelp();
            return 0;
        }
        if (arg == "--verbose" || arg == "-v") {
            global.verbose = true;
            idr::log::setVerbose(true);
            continue;
        }
        if (arg == "--log-file") {
            if (i + 1 >= argc) {
                idr::log::error("missing path for --log-file");
                return 1;
            }
            global.log_file = argv[++i];
            idr::log::setFilePath(global.log_file);
            continue;
        }
        if (!arg.empty() && arg[0] != '-') {
            cmd_index = i;
            break;
        }
        idr::log::error(std::string("unknown argument: ") + std::string(arg));
        return 1;
    }

    if (cmd_index < 0) {
        std::cerr << "idr-cli: no command specified (try --help)\n";
        return 1;
    }

    if (global.verbose) {
        idr::log::debug("verbose logging enabled");
    }

    std::vector<char*> shifted;
    shifted.reserve(static_cast<std::size_t>(argc - cmd_index + 1));
    shifted.push_back(argv[0]);
    for (int i = cmd_index; i < argc; ++i) {
        shifted.push_back(argv[i]);
    }

    return dispatchCommand(static_cast<int>(shifted.size()), shifted.data());
}
