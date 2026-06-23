#include "idr/analyze.h"
#include "idr/decompile.h"

#include "core/address.h"

#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace {

int fail(const char* msg) {
    std::fprintf(stderr, "decompile_fixture_test FAIL: %s\n", msg);
    return 1;
}

std::string repoRoot() {
#ifdef IDR_REPO_ROOT
    return IDR_REPO_ROOT;
#else
    return "..";
#endif
}

struct FixtureEntry {
    idr::DWord adr{};
    std::string tag;
};

std::vector<FixtureEntry> loadManifest(const std::string& path) {
    std::ifstream in(path);
    if (!in) {
        throw std::runtime_error("cannot open manifest: " + path);
    }
    std::vector<FixtureEntry> entries;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') {
            continue;
        }
        std::istringstream iss(line);
        std::string adr_text;
        std::string tag;
        if (!(iss >> adr_text >> tag)) {
            continue;
        }
        FixtureEntry e{};
        e.adr = static_cast<idr::DWord>(std::stoul(adr_text, nullptr, 16));
        e.tag = tag;
        entries.push_back(std::move(e));
    }
    return entries;
}

std::vector<std::string> readLines(const std::string& path) {
    std::ifstream in(path);
    if (!in) {
        throw std::runtime_error("cannot open fixture: " + path);
    }
    std::vector<std::string> lines;
    std::string line;
    while (std::getline(in, line)) {
        lines.push_back(line);
    }
    return lines;
}

bool sameLines(const std::vector<std::string>& expected, const std::vector<idr::IdrString>& actual) {
    if (expected.size() != actual.size()) {
        return false;
    }
    for (std::size_t i = 0; i < expected.size(); ++i) {
        if (expected[i] != actual[i]) {
            return false;
        }
    }
    return true;
}

void printDiff(
    const std::string& tag,
    const std::vector<std::string>& expected,
    const std::vector<idr::IdrString>& actual) {
    std::fprintf(stderr, "fixture mismatch: %s (expected %zu lines, got %zu)\n", tag.c_str(), expected.size(), actual.size());
    const std::size_t limit = std::max(expected.size(), actual.size());
    for (std::size_t i = 0; i < limit && i < 12; ++i) {
        const char* exp = i < expected.size() ? expected[i].c_str() : "<missing>";
        const char* got = i < actual.size() ? actual[i].c_str() : "<missing>";
        if (i >= expected.size() || i >= actual.size() || expected[i] != actual[i]) {
            std::fprintf(stderr, "  line %zu:\n    expected: %s\n    actual:   %s\n", i + 1, exp, got);
        }
    }
}

}  // namespace

int main() {
    using namespace idr::analyze;

    const std::string root = repoRoot();
    const std::string fixture_dir = root + "/modern/tests/fixtures/decompile";
    const std::string manifest_path = fixture_dir + "/manifest.txt";

    std::vector<FixtureEntry> entries;
    try {
        entries = loadManifest(manifest_path);
    } catch (const std::exception& ex) {
        std::fprintf(stderr, "%s\n", ex.what());
        return fail("load manifest");
    }
    if (entries.empty()) {
        return fail("manifest has no entries");
    }

    std::fprintf(stderr, "[1/3] loading Idr.exe (%zu fixtures)\n", entries.size());
    idr::PeImage pe;
    idr::PeLoadOptions pe_opts{};
    pe_opts.resolve_delphi_entry = false;
    const std::string exe_path = root + "/bin/Idr.exe";
    if (!pe.loadFromFile(exe_path, pe_opts)) {
        return fail("load Idr.exe");
    }

    std::fprintf(stderr, "[2/3] analyze 19 steps (~90s)...\n");
    AnalyzeContext ctx;
    AnalyzeLoadOptions opts{};
    opts.kb_dir = root;
    opts.delphi_version_hint = 7;
    if (!ctx.loadFromPe(std::move(pe), opts)) {
        return fail("AnalyzeContext::loadFromPe");
    }

    if (ctx.runSteps(1, kLastAnalyzeStep) < kLastAnalyzeStep) {
        return fail("analysis incomplete");
    }
    std::fprintf(stderr, "[2/3] analyze done\n");

    std::fprintf(stderr, "[3/3] compare golden output\n");
    idr::decompile::DecompileSession session(ctx);
    int checked = 0;

    for (const FixtureEntry& entry : entries) {
        std::fprintf(stderr, "  check %s (%s)...\n", entry.tag.c_str(), idr::address::val2Str8(entry.adr).c_str());
        const std::string adr_str = idr::address::val2Str8(entry.adr);
        const std::string golden_path = fixture_dir + "/" + adr_str + ".txt";

        std::vector<std::string> expected;
        try {
            expected = readLines(golden_path);
        } catch (const std::exception& ex) {
            std::fprintf(stderr, "%s\n", ex.what());
            return fail("read golden file");
        }

        std::vector<idr::IdrString> actual;
        try {
            actual = session.decompileProc(entry.adr);
        } catch (const std::exception& ex) {
            std::fprintf(stderr, "decompile %s (%s): %s\n", entry.tag.c_str(), adr_str.c_str(), ex.what());
            return fail("decompileProc threw");
        }

        if (!sameLines(expected, actual)) {
            printDiff(entry.tag, expected, actual);
            return fail("golden mismatch");
        }
        ++checked;
    }

    std::printf("decompile_fixture_test OK: %d procs matched golden output\n", checked);
    return 0;
}
