#pragma once

// Export writers (Phase 8: T-081+).

#include "idr/analyze.h"

#include <string>
#include <vector>

namespace idr {
namespace export_fmt {

std::string baseNameNoExt(const std::string& path);
std::string outputPath(const std::string& input_path, const std::string& out_dir, const std::string& ext);

bool writeLst(analyze::AnalyzeContext& ctx, const std::string& path);
bool writeIdc(analyze::AnalyzeContext& ctx, const std::string& path, int split_size = 0,
              std::size_t max_output_bytes = 0);
bool writePas(analyze::AnalyzeContext& ctx, const std::string& out_dir);
bool writeIdp(analyze::AnalyzeContext& ctx, const std::string& path);
bool readIdp(analyze::AnalyzeContext& ctx, const std::string& path, const analyze::AnalyzeLoadOptions& opts);
bool peekIdpSummary(const std::string& path, int* delphi_version);
int collectIdpTypes(const analyze::AnalyzeContext& ctx, std::vector<TypeRec>* out);
int countIdpClassTreeNodes(const analyze::AnalyzeContext& ctx);

}  // namespace export_fmt
}  // namespace idr
