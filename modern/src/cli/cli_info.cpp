#include "cli/cli_shared.h"

#include "idr/export.h"

#include <core/log.h>

#include <iostream>

namespace idr {
namespace cli {

namespace {

int countNamedVmts(const idr::InfoStore& store) {
    int count = 0;
    store.forEach([&](int, const idr::InfoRec& rec) {
        if (rec.kind == ikVMT && rec.hasName()) {
            ++count;
        }
    });
    return count;
}

}  // namespace

int runInfo(const FileOptions& opts, bool quick) {
    if (opts.input_file.empty()) {
        log::error("missing <file> argument");
        printInfoHelp();
        return 1;
    }
    if (!fileExists(opts.input_file)) {
        log::error("file not found: " + opts.input_file);
        return 1;
    }
    if (!isPeFile(opts.input_file) && !isIdpFile(opts.input_file)) {
        log::error("unsupported file type (expected PE or .idp)");
        return 1;
    }

    if (isIdpFile(opts.input_file) && quick) {
        int delphi_version = opts.delphi_version;
        if (delphi_version <= 0 && !export_fmt::peekIdpSummary(opts.input_file, &delphi_version)) {
            log::error("failed to read IDP header: " + opts.input_file);
            return 1;
        }
        printSummaryJson(opts, delphi_version, 0, 0, 0, true);
        return 0;
    }

    if (isPeFile(opts.input_file) && quick) {
        idr::PeImage pe;
        idr::PeLoadOptions pe_opts{};
        pe_opts.resolve_delphi_entry = false;
        pe_opts.delphi_version_hint = opts.delphi_version;
        if (!pe.loadFromFile(opts.input_file, pe_opts)) {
            log::error("failed to load PE image: " + opts.input_file);
            return 1;
        }

        const std::string kb_dir = resolveKbDir(opts.kb_dir);
        int delphi_version = opts.delphi_version;
        if (delphi_version <= 0) {
            delphi_version = pe.detectDelphiVersion(kb_dir);
        }

        const int forms = static_cast<int>(pe.enumDfmResources().size());
        int units = 0;
        if (delphi_version > 0) {
            units = static_cast<int>(pe.loadUnits(delphi_version).size());
        }

        printSummaryJson(opts, delphi_version, units, 0, forms, false);
        return 0;
    }

    log::info("loading: " + opts.input_file);

    idr::analyze::AnalyzeContext ctx;
    if (!loadProjectContext(opts, &ctx)) {
        return 1;
    }

    const int forms = static_cast<int>(ctx.pe().enumDfmResources().size());
    printSummaryJson(opts, ctx.delphiVersion(), ctx.unitsNum(), countNamedVmts(ctx.infos()), forms, true);
    return 0;
}

}  // namespace cli
}  // namespace idr
