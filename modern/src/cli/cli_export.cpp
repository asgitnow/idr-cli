#include "cli/cli_shared.h"

#include "idr/export.h"

#include <core/log.h>

#include <filesystem>

namespace idr {
namespace cli {

namespace fs = std::filesystem;

int runExport(const ExportOptions& opts) {
    if (opts.input_file.empty()) {
        log::error("missing <file> argument");
        printExportHelp();
        return 1;
    }

    if (!opts.export_lst && !opts.export_idc && !opts.export_pas && !opts.export_idp) {
        log::error("missing --format (lst, idc, pas, idp, or all)");
        printExportHelp();
        return 1;
    }

    if (!isPeFile(opts.input_file) && !isIdpFile(opts.input_file)) {
        log::error("unsupported file type (expected PE or .idp)");
        return 1;
    }

    log::info("loading: " + opts.input_file);

    idr::analyze::AnalyzeContext ctx;
    if (!loadProjectContext(opts, &ctx)) {
        return 1;
    }

    if (!opts.out_dir.empty()) {
        std::error_code ec;
        fs::create_directories(opts.out_dir, ec);
    }

    if (opts.export_lst) {
        const std::string lst_path = export_fmt::outputPath(opts.input_file, opts.out_dir, ".lst");
        log::info("exporting LST: " + lst_path);
        if (!export_fmt::writeLst(ctx, lst_path)) {
            log::error("failed to write LST: " + lst_path);
            return 1;
        }
    }

    if (opts.export_idc) {
        const std::string idc_path = export_fmt::outputPath(opts.input_file, opts.out_dir, ".idc");
        log::info("exporting IDC: " + idc_path);
        if (!export_fmt::writeIdc(ctx, idc_path)) {
            log::error("failed to write IDC: " + idc_path);
            return 1;
        }
    }

    if (opts.export_pas) {
        std::string pas_dir = opts.out_dir;
        if (pas_dir.empty()) {
            pas_dir = export_fmt::baseNameNoExt(opts.input_file) + "_pas";
        }
        log::info("exporting PAS project: " + pas_dir);
        if (!export_fmt::writePas(ctx, pas_dir)) {
            log::error("failed to write PAS project: " + pas_dir);
            return 1;
        }
    }

    if (opts.export_idp) {
        if (isIdpFile(opts.input_file) && opts.out_dir.empty()) {
            log::info("IDP input already a project file; skipping idp re-export");
        } else {
            const std::string idp_path = export_fmt::outputPath(opts.input_file, opts.out_dir, ".idp");
            log::info("exporting IDP: " + idp_path);
            if (!export_fmt::writeIdp(ctx, idp_path)) {
                log::error("failed to write IDP: " + idp_path);
                return 1;
            }
        }
    }

    return 0;
}

}  // namespace cli
}  // namespace idr
