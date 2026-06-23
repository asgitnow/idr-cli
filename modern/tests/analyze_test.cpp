#include "idr/analyze.h"

#include <cstdio>
#include <string>
#include <vector>

namespace {

int fail(const char* msg) {
    std::fprintf(stderr, "analyze_test FAIL: %s\n", msg);
    return 1;
}

std::string repoRoot() {
#ifdef IDR_REPO_ROOT
    return IDR_REPO_ROOT;
#else
    return "..";
#endif
}

int countVmt(const idr::InfoStore& store) {
    int count = 0;
    store.forEach([&](int, const idr::InfoRec& rec) {
        if (rec.kind == 0x23 && rec.hasName()) {
            ++count;
        }
    });
    return count;
}

}  // namespace

int main() {
    using namespace idr::analyze;

    if (std::string(stepName(10)) != "AnalyzeCode1") {
        return fail("stepName(10)");
    }

    AnalyzeContext ctx;
    std::vector<std::string> progress;

    ctx.setProgressCallback([&](int step, int total, const char* label, const char* detail) {
        char buf[256];
        std::snprintf(buf, sizeof(buf), "[%d/%d] %s %s", step, total, label, detail ? detail : "");
        progress.push_back(buf);
    });

    idr::PeImage pe;
    idr::PeLoadOptions pe_opts{};
    pe_opts.resolve_delphi_entry = false;
    const std::string exe_path = repoRoot() + "/bin/Idr.exe";
    if (!pe.loadFromFile(exe_path, pe_opts)) {
        return fail("load Idr.exe");
    }

    AnalyzeLoadOptions opts{};
    opts.kb_dir = repoRoot();
    opts.delphi_version_hint = 7;

    if (!ctx.loadFromPe(std::move(pe), opts)) {
        return fail("AnalyzeContext::loadFromPe");
    }

    const int last = ctx.runSteps(1, kLastAnalyzeStep);
    if (last < kLastAnalyzeStep) {
        return fail("runSteps should complete step 19");
    }

    if (ctx.countFlags(cfProcStart) == 0) {
        return fail("expected cfProcStart");
    }
    if (ctx.countFlags(cfPass0) == 0) {
        return fail("expected cfPass0");
    }
    if (ctx.countFlags(cfPass1) == 0) {
        return fail("expected cfPass1 after AnalyzeCode1");
    }
    if (ctx.countFlags(cfPass2) == 0) {
        return fail("expected cfPass2 after AnalyzeCode2");
    }

    const int vmt_count = countVmt(ctx.infos());
    if (vmt_count == 0) {
        return fail("expected ikVMT records");
    }

    if (static_cast<int>(progress.size()) < kLastAnalyzeStep) {
        return fail("progress callback should report all steps");
    }

    std::printf(
        "analyze_test OK: steps=1..%d procStart=%d pass0=%d pass1=%d pass2=%d vmts=%d progress=%zu\n",
        last, ctx.countFlags(cfProcStart), ctx.countFlags(cfPass0), ctx.countFlags(cfPass1),
        ctx.countFlags(cfPass2), vmt_count, progress.size());
    return 0;
}
