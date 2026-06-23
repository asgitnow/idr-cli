#include "idr/export.h"

#include "idr/analyze.h"
#include "idr/types.h"

#include <cstdio>
#include <fstream>
#include <string>
#include <sys/stat.h>

namespace {

int fail(const char* msg) {
    std::fprintf(stderr, "export_pas_test FAIL: %s\n", msg);
    return 1;
}

std::string repoRoot() {
#ifdef IDR_REPO_ROOT
    return IDR_REPO_ROOT;
#else
    return "..";
#endif
}

bool fileContains(const std::string& path, const char* needle) {
    std::ifstream in(path);
    if (!in) {
        return false;
    }
    std::string line;
    while (std::getline(in, line)) {
        if (line.find(needle) != std::string::npos) {
            return true;
        }
    }
    return false;
}

bool fileExists(const std::string& path) {
    struct stat st {};
    return stat(path.c_str(), &st) == 0;
}

}  // namespace

int main() {
    using namespace idr::analyze;

    const std::string exe_path = repoRoot() + "/bin/Idr.exe";
    const std::string out_dir = repoRoot() + "/modern/build/test_export_Idr_pas";

    AnalyzeContext ctx;
    idr::PeImage pe;
    idr::PeLoadOptions pe_opts{};
    pe_opts.resolve_delphi_entry = false;
    if (!pe.loadFromFile(exe_path, pe_opts)) {
        return fail("load Idr.exe");
    }

    AnalyzeLoadOptions load_opts{};
    load_opts.kb_dir = repoRoot();
    load_opts.delphi_version_hint = 7;
    if (!ctx.loadFromPe(std::move(pe), load_opts)) {
        return fail("AnalyzeContext::loadFromPe");
    }

    if (ctx.runSteps(1, kLastAnalyzeStep) < kLastAnalyzeStep) {
        return fail("runSteps");
    }

    if (!idr::export_fmt::writePas(ctx, out_dir)) {
        return fail("writePas");
    }

    const std::string dpr_path = out_dir + "/Idr.dpr";
    if (!fileExists(dpr_path)) {
        return fail("missing Idr.dpr");
    }
    if (!fileContains(dpr_path, "program Idr")) {
        return fail("dpr missing program Idr");
    }

    bool found_pas = false;
    for (const UnitRec& unit : ctx.units()) {
        if (unit.trivial || unit.kb || unit.names.empty()) {
            continue;
        }
        const std::string pas_path = out_dir + "/" + unit.names[0] + ".pas";
        if (!fileExists(pas_path)) {
            continue;
        }
        if (!fileContains(pas_path, ("unit " + unit.names[0]).c_str())) {
            return fail("pas missing unit header");
        }
        found_pas = true;
        break;
    }
    if (!found_pas) {
        return fail("no unit .pas file found");
    }

    const std::string dfm_path = out_dir + "/TFMAIN_11011981.dfm";
    if (!fileExists(dfm_path)) {
        return fail("missing TFMAIN_11011981.dfm");
    }

    std::printf("export_pas_test OK: %s\n", out_dir.c_str());
    return 0;
}
