// One-shot generator for decompile golden fixtures (T-073).
// Runs analysis ONCE, then decompiles fixed proc addresses.
// Usage: idr_decompile_fixture_gen [repo_root]
#include "idr/analyze.h"
#include "idr/decompile.h"

#include "core/address.h"

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <vector>

namespace {

std::string repoRoot(int argc, char** argv) {
    if (argc > 1) {
        return argv[1];
    }
#ifdef IDR_REPO_ROOT
    return IDR_REPO_ROOT;
#else
    return "..";
#endif
}

void writeLines(const std::string& path, const std::vector<idr::IdrString>& lines) {
    std::ofstream out(path);
    if (!out) {
        std::fprintf(stderr, "cannot write %s\n", path.c_str());
        std::exit(1);
    }
    for (const idr::IdrString& line : lines) {
        out << line << '\n';
    }
}

struct FixedEntry {
    idr::DWord adr;
    const char* tag;
};

// Chosen from idr_decompile_fixture_probe on bin/Idr.exe (printable names, size 19–86).
constexpr FixedEntry kFixtures[] = {
    {0x0040244C, "TFMain_Destroy"},
    {0x00402CE8, "TFMain_miExitClick"},
    {0x0046CB00, "TFTypeInfo_bSaveClick"},
};

}  // namespace

int main(int argc, char** argv) {
    using namespace idr::analyze;

    const std::string root = repoRoot(argc, argv);
    const std::string exe_path = root + "/bin/Idr.exe";
    const std::string fixture_dir = root + "/modern/tests/fixtures/decompile";

    std::fprintf(stderr, "[1/3] loading %s\n", exe_path.c_str());
    idr::PeImage pe;
    idr::PeLoadOptions pe_opts{};
    pe_opts.resolve_delphi_entry = false;
    if (!pe.loadFromFile(exe_path, pe_opts)) {
        std::fprintf(stderr, "load failed\n");
        return 1;
    }

    std::fprintf(stderr, "[2/3] analyze 19 steps (~90s)...\n");
    AnalyzeContext ctx;
    AnalyzeLoadOptions opts{};
    opts.kb_dir = root;
    opts.delphi_version_hint = 7;
    if (!ctx.loadFromPe(std::move(pe), opts)) {
        std::fprintf(stderr, "AnalyzeContext::loadFromPe failed\n");
        return 1;
    }
    if (ctx.runSteps(1, kLastAnalyzeStep) < kLastAnalyzeStep) {
        std::fprintf(stderr, "analysis incomplete\n");
        return 1;
    }
    std::fprintf(stderr, "[2/3] analyze done\n");

    std::fprintf(stderr, "[3/3] decompile %zu fixtures\n", sizeof(kFixtures) / sizeof(kFixtures[0]));
    idr::decompile::DecompileSession session(ctx);

    std::ofstream manifest(fixture_dir + "/manifest.txt");
    if (!manifest) {
        std::fprintf(stderr, "cannot write manifest\n");
        return 1;
    }
    manifest << "# T-073 golden fixtures for bin/Idr.exe (Delphi 7)\n";
    manifest << "# format: hex_address tag\n";

    for (const FixedEntry& e : kFixtures) {
        const int proc_size = ctx.getProcSize(e.adr);
        if (proc_size <= 0) {
            std::fprintf(stderr, "skip %s: not a proc at %s\n", e.tag, idr::address::val2Str8(e.adr).c_str());
            continue;
        }

        std::fprintf(stderr, "  decompile %s (%s, size=%d)...\n", e.tag, idr::address::val2Str8(e.adr).c_str(), proc_size);
        std::vector<idr::IdrString> body;
        try {
            body = session.decompileProc(e.adr);
        } catch (const std::exception& ex) {
            std::fprintf(stderr, "decompile %s failed: %s\n", e.tag, ex.what());
            return 1;
        }

        const std::string adr_str = idr::address::val2Str8(e.adr);
        const std::string out_path = fixture_dir + "/" + adr_str + ".txt";
        writeLines(out_path, body);
        manifest << adr_str << ' ' << e.tag << '\n';
        std::printf("wrote %s (%zu lines) tag=%s\n", out_path.c_str(), body.size(), e.tag);
    }

    std::printf("manifest: %s/manifest.txt\n", fixture_dir.c_str());
    return 0;
}
