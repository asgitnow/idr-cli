#include "cli/cli_shared.h"

#include <core/log.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <iostream>

namespace idr {
namespace cli {

namespace {

bool dirHasSysKb(const std::string& dir) {
    for (int v : {2, 3, 4, 5, 6, 7}) {
        if (fileExists(dir + "/syskb" + std::to_string(v) + ".bin")) {
            return true;
        }
    }
    return false;
}

}  // namespace

std::string extensionLower(const std::string& path) {
    const auto dot = path.find_last_of('.');
    if (dot == std::string::npos || dot + 1 >= path.size()) {
        return {};
    }
    std::string ext = path.substr(dot);
    std::transform(ext.begin(), ext.end(), ext.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return ext;
}

bool fileExists(const std::string& path) {
    if (path.empty()) {
        return false;
    }
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) {
        return false;
    }
    std::fclose(f);
    return true;
}

bool isPeFile(const std::string& path) {
    const std::string ext = extensionLower(path);
    return ext == ".exe" || ext == ".dll" || ext == ".bpl" || ext == ".scr" || ext == ".ocx";
}

bool isIdpFile(const std::string& path) {
    return extensionLower(path) == ".idp";
}

std::string resolveKbDir(const std::string& hint) {
    if (!hint.empty() && dirHasSysKb(hint)) {
        return hint;
    }

    std::vector<std::string> candidates;
    if (!hint.empty()) {
        candidates.push_back(hint);
    }

#ifdef IDR_REPO_ROOT
    candidates.emplace_back(IDR_REPO_ROOT);
#endif

    const char* env = std::getenv("IDR_HOME");
    if (env && *env) {
        candidates.emplace_back(env);
    }

    candidates.emplace_back(".");
    candidates.emplace_back("..");

    for (const std::string& dir : candidates) {
        if (dirHasSysKb(dir)) {
            return dir;
        }
    }

    return hint.empty() ? "." : hint;
}

std::string delphiVersionLabel(int version) {
    if (version <= 0) {
        return "unknown";
    }
    if (version <= 2010) {
        return std::to_string(version);
    }
    return "XE" + std::to_string(version - 2010);
}

std::string jsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':
                out += "\\\"";
                break;
            case '\\':
                out += "\\\\";
                break;
            case '\b':
                out += "\\b";
                break;
            case '\f':
                out += "\\f";
                break;
            case '\n':
                out += "\\n";
                break;
            case '\r':
                out += "\\r";
                break;
            case '\t':
                out += "\\t";
                break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += static_cast<char>(c);
                }
                break;
        }
    }
    return out;
}

void printSummaryJson(const FileOptions& opts, int delphi_version, int units, int classes, int forms,
                      bool analysis_complete) {
    std::cout << "{\n"
              << "  \"status\": \"ok\",\n"
              << "  \"file\": \"" << jsonEscape(opts.input_file) << "\",\n"
              << "  \"delphi_version\": " << delphi_version << ",\n"
              << "  \"delphi_version_label\": \"" << jsonEscape(delphiVersionLabel(delphi_version)) << "\",\n"
              << "  \"units\": " << units << ",\n"
              << "  \"classes\": " << classes << ",\n"
              << "  \"forms\": " << forms << ",\n"
              << "  \"analysis_complete\": " << (analysis_complete ? "true" : "false") << "\n"
              << "}\n";
}

void printMainHelp() {
    std::cout << "idr-cli — IDR modern CLI (VCL-free)\n\n"
              << "Usage:\n"
              << "  idr-cli [global-options] <command> [command-options]\n\n"
              << "Global options:\n"
              << "  --version, -V       Print version and exit\n"
              << "  --help, -h          Show this help\n"
              << "  --verbose, -v       Enable debug logging on stderr\n"
              << "  --log-file PATH     Append logs to PATH\n\n"
              << "Commands:\n"
              << "  analyze <file>      Load PE and run the analysis pipeline\n"
              << "  info <file>         Print JSON summary to stdout\n"
              << "  export <file>       Export lst/idc/pas/idp\n"
              << "  help [command]      Show help for a command\n\n"
              << "Examples:\n"
              << "  idr-cli analyze app.exe --version 7 --kb-dir C:\\IDR\n"
              << "  idr-cli info app.exe --quick\n"
              << "  idr-cli help analyze\n";
}

void printAnalyzeHelp() {
    std::cout << "idr-cli analyze — run the 19-step analysis pipeline\n\n"
              << "Usage:\n"
              << "  idr-cli analyze <file> [options]\n\n"
              << "Arguments:\n"
              << "  <file>              Target .exe / .dll / .bpl / .scr / .ocx\n\n"
              << "Options:\n"
              << "  --version N         Delphi version hint (0=auto, default 0)\n"
              << "  --kb PATH           Custom knowledge base .bin file\n"
              << "  --kb-dir DIR        Directory containing syskb{N}.bin\n"
              << "  --out DIR           Output directory (reserved for export)\n"
              << "  --steps FROM-TO     Run steps FROM through TO (default 1-19)\n"
              << "  --help, -h          Show this help\n";
}

void printInfoHelp() {
    std::cout << "idr-cli info — print JSON summary to stdout\n\n"
              << "Usage:\n"
              << "  idr-cli info <file> [options]\n\n"
              << "Arguments:\n"
              << "  <file>              Target PE or .idp project file\n\n"
              << "Options:\n"
              << "  --quick             Skip full load (.idp: header only; PE: metadata only)\n"
              << "  --version N         Delphi version hint (0=auto)\n"
              << "  --kb PATH           Custom knowledge base .bin file\n"
              << "  --kb-dir DIR        Directory containing syskb{N}.bin\n"
              << "  --help, -h          Show this help\n";
}

void printExportHelp() {
    std::cout << "idr-cli export — export analysis results\n\n"
              << "Usage:\n"
              << "  idr-cli export <file> --format FMT [options]\n\n"
              << "Arguments:\n"
              << "  <file>              Target PE or .idp project file\n\n"
              << "Options:\n"
              << "  --format FMT        Comma-separated: lst, idc, pas, idp, all\n"
              << "  --out DIR           Output directory\n"
              << "  --version N         Delphi version hint (0=auto)\n"
              << "  --kb PATH           Custom knowledge base .bin file\n"
              << "  --kb-dir DIR        Directory containing syskb{N}.bin\n"
              << "  --help, -h          Show this help\n\n"
              << "Formats: lst (single file), idc (single file), pas (directory with .pas/.dfm/.dpr)\n";
}

}  // namespace cli
}  // namespace idr
