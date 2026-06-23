#include "idr/bridge.h"

#include "idr/analyze.h"
#include "idr/export.h"
#include "idr/pe.h"

#include <core/log.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

std::string g_version = "0.1.0";

bool dirHasSysKb(const std::string& dir) {
    for (int v : {2, 3, 4, 5, 6, 7}) {
        const std::string path = dir + "/syskb" + std::to_string(v) + ".bin";
        FILE* f = std::fopen(path.c_str(), "rb");
        if (f) {
            std::fclose(f);
            return true;
        }
    }
    return false;
}

std::string resolveKbDir(const char* hint) {
    if (hint && *hint && dirHasSysKb(hint)) {
        return hint;
    }

    std::vector<std::string> candidates;
    if (hint && *hint) {
        candidates.emplace_back(hint);
    }

#ifdef IDR_REPO_ROOT
    candidates.emplace_back(IDR_REPO_ROOT);
#endif

    if (const char* env = std::getenv("IDR_HOME")) {
        if (*env) {
            candidates.emplace_back(env);
        }
    }

    candidates.emplace_back(".");
    candidates.emplace_back("..");

    for (const std::string& dir : candidates) {
        if (dirHasSysKb(dir)) {
            return dir;
        }
    }

    return (hint && *hint) ? hint : ".";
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

int countNamedVmts(const idr::InfoStore& store) {
    int count = 0;
    store.forEach([&](int, const idr::InfoRec& rec) {
        if (rec.kind == ikVMT && rec.hasName()) {
            ++count;
        }
    });
    return count;
}

int writeErrorJson(char* out, int out_size, const char* message) {
    if (!out || out_size <= 0) {
        return -1;
    }
    const int n = std::snprintf(out, static_cast<size_t>(out_size),
                                "{\"status\":\"error\",\"message\":\"%s\"}", jsonEscape(message).c_str());
    return (n < 0 || n >= out_size) ? -1 : n;
}

bool isPePath(const char* path) {
    if (!path || !*path) {
        return false;
    }
    const char* dot = std::strrchr(path, '.');
    if (!dot) {
        return false;
    }
    auto ieq = [](const char* a, const char* b) {
        for (; *a && *b; ++a, ++b) {
            const char ca = (*a >= 'A' && *a <= 'Z') ? static_cast<char>(*a + 32) : *a;
            const char cb = (*b >= 'A' && *b <= 'Z') ? static_cast<char>(*b + 32) : *b;
            if (ca != cb) {
                return false;
            }
        }
        return *a == *b;
    };
    return ieq(dot, ".exe") || ieq(dot, ".dll") || ieq(dot, ".bpl") || ieq(dot, ".scr") || ieq(dot, ".ocx");
}

std::string strOrEmpty(const char* s) {
    return (s && *s) ? s : std::string{};
}

int writeSummaryJson(
    const char* pe_path,
    const idr::analyze::AnalyzeContext& ctx,
    unsigned export_flags,
    char* out_json,
    int out_json_size) {
    const int forms = static_cast<int>(ctx.pe().enumDfmResources().size());
    const int classes = countNamedVmts(ctx.infos());
    const std::string file_esc = jsonEscape(pe_path);
    const std::string label_esc = jsonEscape(delphiVersionLabel(ctx.delphiVersion()));

    std::string exports_obj;
    if (export_flags != 0) {
        exports_obj = ",\n  \"exports\": {";
        bool first = true;
        auto append = [&](const char* key) {
            if (!first) {
                exports_obj += ',';
            }
            exports_obj += std::string("\n    \"") + key + "\": true";
            first = false;
        };
        if (export_flags & IDR_BRIDGE_EXPORT_LST) {
            append("lst");
        }
        if (export_flags & IDR_BRIDGE_EXPORT_IDC) {
            append("idc");
        }
        if (export_flags & IDR_BRIDGE_EXPORT_PAS) {
            append("pas");
        }
        if (export_flags & IDR_BRIDGE_EXPORT_IDP) {
            append("idp");
        }
        exports_obj += first ? " " : "\n  ";
        exports_obj += '}';
    }

    const int n = std::snprintf(
        out_json, static_cast<size_t>(out_json_size),
        "{\n"
        "  \"status\": \"ok\",\n"
        "  \"file\": \"%s\",\n"
        "  \"delphi_version\": %d,\n"
        "  \"delphi_version_label\": \"%s\",\n"
        "  \"units\": %d,\n"
        "  \"classes\": %d,\n"
        "  \"forms\": %d,\n"
        "  \"analysis_complete\": true%s\n"
        "}",
        file_esc.c_str(), ctx.delphiVersion(), label_esc.c_str(), ctx.unitsNum(), classes, forms,
        exports_obj.c_str());

    if (n < 0 || n >= out_json_size) {
        return writeErrorJson(out_json, out_json_size, "output buffer too small");
    }
    return n;
}

bool runExports(
    idr::analyze::AnalyzeContext& ctx,
    const char* pe_path,
    const std::string& out_dir,
    unsigned export_flags,
    char* out_json,
    int out_json_size) {
    const std::string pe = pe_path;
    const std::string out = out_dir;

    if (!out.empty()) {
        std::error_code ec;
        fs::create_directories(out, ec);
    }

    if (export_flags & IDR_BRIDGE_EXPORT_LST) {
        const std::string lst_path = idr::export_fmt::outputPath(pe, out, ".lst");
        if (!idr::export_fmt::writeLst(ctx, lst_path)) {
            writeErrorJson(out_json, out_json_size, ("failed to write LST: " + lst_path).c_str());
            return false;
        }
    }

    if (export_flags & IDR_BRIDGE_EXPORT_IDC) {
        const std::string idc_path = idr::export_fmt::outputPath(pe, out, ".idc");
        if (!idr::export_fmt::writeIdc(ctx, idc_path)) {
            writeErrorJson(out_json, out_json_size, ("failed to write IDC: " + idc_path).c_str());
            return false;
        }
    }

    if (export_flags & IDR_BRIDGE_EXPORT_PAS) {
        std::string pas_dir = out;
        if (pas_dir.empty()) {
            pas_dir = idr::export_fmt::baseNameNoExt(pe) + "_pas";
        }
        if (!idr::export_fmt::writePas(ctx, pas_dir)) {
            writeErrorJson(out_json, out_json_size, ("failed to write PAS project: " + pas_dir).c_str());
            return false;
        }
    }

    if (export_flags & IDR_BRIDGE_EXPORT_IDP) {
        const std::string idp_path = idr::export_fmt::outputPath(pe, out, ".idp");
        if (!idr::export_fmt::writeIdp(ctx, idp_path)) {
            writeErrorJson(out_json, out_json_size, ("failed to write IDP: " + idp_path).c_str());
            return false;
        }
    }

    return true;
}

}  // namespace

extern "C" {

const char* idr_bridge_version(void) {
    return g_version.c_str();
}

int idr_bridge_run(
    const char* pe_path,
    int delphi_version,
    const char* kb_dir,
    const char* out_dir,
    unsigned export_flags,
    int from_step,
    int to_step,
    char* out_json,
    int out_json_size,
    idr_bridge_progress_fn progress,
    void* progress_user) {
    if (!out_json || out_json_size <= 0) {
        return -1;
    }
    if (!pe_path || !*pe_path) {
        return writeErrorJson(out_json, out_json_size, "missing pe_path");
    }
    if (!isPePath(pe_path)) {
        return writeErrorJson(out_json, out_json_size, "unsupported file type (expected PE)");
    }

    FILE* probe = std::fopen(pe_path, "rb");
    if (!probe) {
        return writeErrorJson(out_json, out_json_size, "file not found");
    }
    std::fclose(probe);

    if (from_step < 1) {
        from_step = 1;
    }
    if (to_step < from_step) {
        to_step = from_step;
    }
    if (to_step > idr::analyze::kLastAnalyzeStep) {
        to_step = idr::analyze::kLastAnalyzeStep;
    }

    idr::PeImage pe;
    idr::PeLoadOptions pe_opts{};
    pe_opts.resolve_delphi_entry = false;
    pe_opts.delphi_version_hint = delphi_version;
    if (!pe.loadFromFile(pe_path, pe_opts)) {
        return writeErrorJson(out_json, out_json_size, "failed to load PE image");
    }

    idr::analyze::AnalyzeContext ctx;
    idr::analyze::AnalyzeLoadOptions load_opts{};
    load_opts.kb_dir = resolveKbDir(kb_dir);
    load_opts.delphi_version_hint = delphi_version;

    if (!ctx.loadFromPe(std::move(pe), load_opts)) {
        return writeErrorJson(out_json, out_json_size, "failed to initialize analysis context (check kb_dir / Delphi version)");
    }

    ctx.setProgressCallback([progress, progress_user](int step, int total, const char* label, const char* detail) {
        if (progress) {
            progress(progress_user, step, total, label, detail);
        }
    });

    const int last = ctx.runSteps(from_step, to_step);
    if (last < to_step) {
        char msg[128];
        std::snprintf(msg, sizeof(msg), "analysis incomplete (stopped at step %d)", last);
        return writeErrorJson(out_json, out_json_size, msg);
    }

    const std::string out = strOrEmpty(out_dir);
    if (export_flags != 0) {
        if (!runExports(ctx, pe_path, out, export_flags, out_json, out_json_size)) {
            return -1;
        }
    }

    return writeSummaryJson(pe_path, ctx, export_flags, out_json, out_json_size);
}

int idr_bridge_analyze(
    const char* pe_path,
    int delphi_version,
    const char* kb_dir,
    int from_step,
    int to_step,
    char* out_json,
    int out_json_size,
    idr_bridge_progress_fn progress,
    void* progress_user) {
    return idr_bridge_run(pe_path, delphi_version, kb_dir, nullptr, 0, from_step, to_step, out_json, out_json_size,
                          progress, progress_user);
}

}  // extern "C"
