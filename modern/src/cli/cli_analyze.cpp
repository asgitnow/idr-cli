#include "cli/cli_shared.h"

#include "idr/export.h"

#include <core/log.h>

#include <algorithm>
#include <cctype>
#include <cstdio>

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

bool parseStepRange(const std::string& spec, int* from_step, int* to_step) {
    const auto dash = spec.find('-');
    if (dash == std::string::npos) {
        return false;
    }
    try {
        *from_step = std::stoi(spec.substr(0, dash));
        *to_step = std::stoi(spec.substr(dash + 1));
    } catch (...) {
        return false;
    }
    return *from_step >= 1 && *to_step >= *from_step && *to_step <= idr::analyze::kLastAnalyzeStep;
}

}  // namespace

bool parseAnalyzeStepOption(const std::string& value, AnalyzeOptions* opts) {
    return parseStepRange(value, &opts->from_step, &opts->to_step);
}

bool parseExportFormats(const std::string& value, ExportOptions* opts) {
    if (value == "all") {
        opts->export_lst = opts->export_idc = opts->export_pas = opts->export_idp = true;
        return true;
    }

    std::string lower = value;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

    if (lower.find("lst") != std::string::npos) {
        opts->export_lst = true;
    }
    if (lower.find("idc") != std::string::npos) {
        opts->export_idc = true;
    }
    if (lower.find("pas") != std::string::npos) {
        opts->export_pas = true;
    }
    if (lower.find("idp") != std::string::npos) {
        opts->export_idp = true;
    }

    return opts->export_lst || opts->export_idc || opts->export_pas || opts->export_idp;
}

bool loadAnalyzeContext(const AnalyzeOptions& opts, idr::analyze::AnalyzeContext* ctx) {
    if (!fileExists(opts.input_file)) {
        log::error("file not found: " + opts.input_file);
        return false;
    }
    if (!isPeFile(opts.input_file)) {
        log::error("unsupported file type (expected .exe, .dll, .bpl, .scr, .ocx)");
        return false;
    }

    idr::PeImage pe;
    idr::PeLoadOptions pe_opts{};
    pe_opts.resolve_delphi_entry = false;
    pe_opts.delphi_version_hint = opts.delphi_version;
    if (!pe.loadFromFile(opts.input_file, pe_opts)) {
        log::error("failed to load PE image: " + opts.input_file);
        return false;
    }

    idr::analyze::AnalyzeLoadOptions load_opts{};
    load_opts.kb_dir = resolveKbDir(opts.kb_dir);
    load_opts.kb_path = opts.kb_path;
    load_opts.delphi_version_hint = opts.delphi_version;

    if (!ctx->loadFromPe(std::move(pe), load_opts)) {
        log::error("failed to initialize analysis context (check --kb / --kb-dir / Delphi version)");
        return false;
    }

    ctx->setProgressCallback([&](int step, int total, const char* label, const char* detail) {
        char buf[256];
        std::snprintf(buf, sizeof(buf), "[%d/%d] %s %s", step, total, label, detail ? detail : "");
        log::info(buf);
    });

    const int last = ctx->runSteps(opts.from_step, opts.to_step);
    if (last < opts.to_step) {
        log::error("analysis incomplete (stopped at step " + std::to_string(last) + ")");
        return false;
    }

    log::info("analysis completed: procStart=" + std::to_string(ctx->countFlags(cfProcStart)) +
              " vmts=" + std::to_string(countNamedVmts(ctx->infos())));
    return true;
}

bool loadProjectContext(const FileOptions& opts, idr::analyze::AnalyzeContext* ctx) {
    if (isIdpFile(opts.input_file)) {
        idr::analyze::AnalyzeLoadOptions load_opts{};
        load_opts.kb_dir = resolveKbDir(opts.kb_dir);
        load_opts.kb_path = opts.kb_path;
        load_opts.delphi_version_hint = opts.delphi_version;
        if (!idr::export_fmt::readIdp(*ctx, opts.input_file, load_opts)) {
            log::error("failed to load IDP project: " + opts.input_file);
            return false;
        }
        log::info("IDR project loaded (pre-analyzed)");
        return true;
    }

    if (!isPeFile(opts.input_file)) {
        log::error("unsupported file type (expected PE or .idp)");
        return false;
    }

    AnalyzeOptions analyze_opts{};
    static_cast<FileOptions&>(analyze_opts) = opts;
    analyze_opts.kb_dir = resolveKbDir(opts.kb_dir);
    return loadAnalyzeContext(analyze_opts, ctx);
}

int runAnalyze(const AnalyzeOptions& opts) {
    if (opts.input_file.empty()) {
        log::error("missing <file> argument");
        printAnalyzeHelp();
        return 1;
    }

    log::info("loading: " + opts.input_file);

    idr::analyze::AnalyzeContext ctx;
    if (!loadAnalyzeContext(opts, &ctx)) {
        return 1;
    }

    const int forms = static_cast<int>(ctx.pe().enumDfmResources().size());
    printSummaryJson(opts, ctx.delphiVersion(), ctx.unitsNum(), countNamedVmts(ctx.infos()), forms, true);
    return 0;
}

}  // namespace cli
}  // namespace idr
