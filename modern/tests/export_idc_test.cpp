#include "idr/export.h"

#include "idr/analyze.h"

#include <cstdio>
#include <fstream>
#include <string>
#include <sys/stat.h>

namespace {

int fail(const char* msg) {
    std::fprintf(stderr, "export_idc_test FAIL: %s\n", msg);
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

long long fileSizeBytes(const std::string& path) {
    struct stat st {};
    if (stat(path.c_str(), &st) != 0) {
        return -1;
    }
    return static_cast<long long>(st.st_size);
}

}  // namespace

int main() {
    using namespace idr::analyze;

    const std::string exe_path = repoRoot() + "/bin/Idr.exe";
    const std::string out_path = repoRoot() + "/modern/build/test_export_Idr.idc";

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

    if (!idr::export_fmt::writeIdc(ctx, out_path, 0, 64ULL * 1024 * 1024)) {
        return fail("writeIdc");
    }

    const long long size = fileSizeBytes(out_path);
    if (size < 0) {
        return fail("stat output idc");
    }
    if (size > 200LL * 1024 * 1024) {
        return fail("idc output too large (runaway export?)");
    }
    if (size < 64) {
        return fail("idc output too small");
    }

    if (!fileContains(out_path, "#include <idc.idc>")) {
        return fail("missing idc.idc include");
    }
    if (!fileContains(out_path, "static main()")) {
        return fail("missing static main()");
    }
    if (!fileContains(out_path, "MakeNameEx")) {
        return fail("missing MakeNameEx");
    }

    std::printf("export_idc_test OK: %s\n", out_path.c_str());
    return 0;
}
