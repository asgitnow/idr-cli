#include "idr/export.h"

#include "idr/analyze.h"

#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

namespace {

int fail(const char* msg) {
    std::fprintf(stderr, "export_lst_test FAIL: %s\n", msg);
    return 1;
}

std::string repoRoot() {
#ifdef IDR_REPO_ROOT
    return IDR_REPO_ROOT;
#else
    return "..";
#endif
}

bool readProcBlockFromFile(const std::string& path, const std::string& tag, std::vector<std::string>& out) {
    out.clear();
    std::ifstream in(path);
    if (!in) {
        return false;
    }

    const std::string marker = "//" + tag + ";";
    bool in_block = false;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line == marker) {
            in_block = true;
            out.push_back(line);
            continue;
        }
        if (!in_block) {
            continue;
        }
        if (line.rfind("//sub_", 0) == 0 && line != marker) {
            break;
        }
        if (line == "//---------------------------------------------------------------------------" && out.size() > 1) {
            break;
        }
        out.push_back(line);
    }
    return out.size() > 1;
}

bool fileHasSubstring(const std::string& path, const char* needle) {
    std::ifstream in(path);
    if (!in) {
        return false;
    }

    constexpr std::size_t kChunk = 1 << 20;
    std::string chunk(kChunk, '\0');
    const std::string target(needle);
    std::string tail;

    while (in) {
        in.read(chunk.data(), static_cast<std::streamsize>(kChunk));
        const auto got = static_cast<std::size_t>(in.gcount());
        if (got == 0) {
            break;
        }
        std::string window = tail + chunk.substr(0, got);
        if (window.find(target) != std::string::npos) {
            return true;
        }
        if (window.size() > target.size()) {
            tail = window.substr(window.size() - target.size());
        } else {
            tail = window;
        }
    }
    return false;
}

std::vector<std::string> readLines(const std::string& path) {
    std::ifstream in(path);
    if (!in) {
        return {};
    }
    std::vector<std::string> lines;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        lines.push_back(line);
    }
    return lines;
}

std::string normalizeCompareToken(std::string s) {
    while (!s.empty() && s.back() == ' ') {
        s.pop_back();
    }
    const auto pos = s.find(",dword ptr [");
    if (pos != std::string::npos) {
        s.replace(pos, 12, ",[");
    }
    return s;
}

bool linesCompatible(const std::vector<std::string>& expected, const std::vector<std::string>& actual) {
    if (expected.size() > actual.size()) {
        return false;
    }
    for (std::size_t i = 0; i < expected.size(); ++i) {
        if (normalizeCompareToken(expected[i]) != normalizeCompareToken(actual[i])) {
            return false;
        }
    }
    return true;
}

}  // namespace

int main() {
    using namespace idr::analyze;

    const std::string exe_path = repoRoot() + "/bin/Idr.exe";
    const std::string out_path = repoRoot() + "/modern/build/test_export_Idr.lst";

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

    if (!idr::export_fmt::writeLst(ctx, out_path)) {
        return fail("writeLst");
    }

    if (!fileHasSubstring(out_path, "//Unit")) {
        return fail("missing //Unit header");
    }
    if (!fileHasSubstring(out_path, "<VMT>")) {
        return fail("missing <VMT> line");
    }

    const std::string golden_path = repoRoot() + "/modern/tests/fixtures/export_lst/004016C0.txt";
    const std::vector<std::string> golden_lines = readLines(golden_path);
    if (golden_lines.empty()) {
        return fail("missing export_lst golden fixture");
    }

    std::vector<std::string> actual_block;
    if (!readProcBlockFromFile(out_path, "sub_004016C0", actual_block)) {
        return fail("sub_004016C0 block not found in LST");
    }
    if (actual_block.size() < golden_lines.size()) {
        return fail("sub_004016C0 block too short");
    }
    actual_block.resize(golden_lines.size());
    if (!linesCompatible(golden_lines, actual_block)) {
        return fail("sub_004016C0 golden mismatch (legacy LST format)");
    }

    if (fileHasSubstring(out_path, "0x")) {
        return fail("LST contains 0x prefix (expected legacy hex format)");
    }

    std::printf("export_lst_test OK: %s\n", out_path.c_str());
    return 0;
}
