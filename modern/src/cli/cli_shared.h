#pragma once

#include "idr/analyze.h"

#include <string>
#include <vector>

namespace idr {
namespace cli {

struct GlobalOptions {
    bool verbose = false;
    std::string log_file;
};

struct FileOptions {
    std::string input_file;
    int delphi_version = 0;
    std::string kb_path;
    std::string kb_dir;
    std::string out_dir;
};

struct AnalyzeOptions : FileOptions {
    int from_step = 1;
    int to_step = 19;
};

struct ExportOptions : FileOptions {
    std::string format;
    bool export_lst = false;
    bool export_idc = false;
    bool export_pas = false;
    bool export_idp = false;
};

std::string extensionLower(const std::string& path);
bool fileExists(const std::string& path);
bool isPeFile(const std::string& path);
bool isIdpFile(const std::string& path);

std::string resolveKbDir(const std::string& hint);
std::string delphiVersionLabel(int version);
std::string jsonEscape(const std::string& s);
void printSummaryJson(const FileOptions& opts, int delphi_version, int units, int classes, int forms,
                      bool analysis_complete);

void printMainHelp();
void printAnalyzeHelp();
void printInfoHelp();
void printExportHelp();

bool parseAnalyzeStepOption(const std::string& value, AnalyzeOptions* opts);
bool parseExportFormats(const std::string& value, ExportOptions* opts);

bool loadAnalyzeContext(const AnalyzeOptions& opts, idr::analyze::AnalyzeContext* ctx);
bool loadProjectContext(const FileOptions& opts, idr::analyze::AnalyzeContext* ctx);

int runAnalyze(const AnalyzeOptions& opts);
int runInfo(const FileOptions& opts, bool quick);
int runExport(const ExportOptions& opts);

}  // namespace cli
}  // namespace idr
