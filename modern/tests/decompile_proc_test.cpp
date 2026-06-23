#include "idr/analyze.h"
#include "idr/decompile.h"

#include "core/address.h"

#include <cstdio>
#include <string>

namespace {

int fail(const char* msg) {
    std::fprintf(stderr, "decompile_proc_test FAIL: %s\n", msg);
    return 1;
}

std::string repoRoot() {
#ifdef IDR_REPO_ROOT
    return IDR_REPO_ROOT;
#else
    return "..";
#endif
}

bool procHasCall(idr::analyze::AnalyzeContext& ctx, idr::DWord proc_adr) {
    const int proc_size = ctx.getProcSize(proc_adr);
    if (proc_size <= 0) {
        return false;
    }
    int pos = ctx.adr2Pos(proc_adr);
    idr::DWord adr = proc_adr;
    int walked = 0;
    while (walked < proc_size && walked < 512) {
        idr::disasm::DisInfo dis{};
        const int len =
            ctx.disasm().Disassemble(ctx.code() + pos, static_cast<std::int64_t>(adr), &dis, nullptr);
        if (len <= 0) {
            ++pos;
            ++adr;
            ++walked;
            continue;
        }
        if (dis.Call) {
            return true;
        }
        pos += len;
        adr += static_cast<idr::DWord>(len);
        walked += len;
    }
    return false;
}

idr::DWord findNamedProc(idr::analyze::AnalyzeContext& ctx) {
    idr::DWord best = 0;
    idr::DWord fallback = 0;
    ctx.infos().forEach([&](int pos, const idr::InfoRec& rec) {
        if (!rec.hasName() || !rec.procInfo()) {
            return;
        }
        if (rec.kind < ikRefine || rec.kind > ikFunc) {
            return;
        }
        const idr::DWord adr = ctx.pos2Adr(pos);
        if (!fallback) {
            fallback = adr;
        }
        if (!procHasCall(ctx, adr)) {
            return;
        }
        if (!best || rec.getName().find('.') != idr::IdrString::npos) {
            best = adr;
        }
    });
    return best ? best : fallback;
}

bool hasPascalBody(const std::vector<idr::IdrString>& lines) {
    bool has_begin = false;
    bool has_end = false;
    bool has_body = false;
    for (const idr::IdrString& line : lines) {
        if (line == "begin") {
            has_begin = true;
        }
        if (line == "end") {
            has_end = true;
        }
        if (line.find("(...);") != idr::IdrString::npos || line == "Exit;") {
            has_body = true;
        }
        if (line.size() > 2 && line.rfind("//0", 0) == 0) {
            has_body = true;
        }
    }
    return has_begin && has_end && has_body;
}

}  // namespace

int main() {
    using namespace idr::analyze;

    idr::PeImage pe;
    idr::PeLoadOptions pe_opts{};
    pe_opts.resolve_delphi_entry = false;
    const std::string exe_path = repoRoot() + "/bin/Idr.exe";
    if (!pe.loadFromFile(exe_path, pe_opts)) {
        return fail("load Idr.exe");
    }

    AnalyzeContext ctx;
    AnalyzeLoadOptions opts{};
    opts.kb_dir = repoRoot();
    opts.delphi_version_hint = 7;
    if (!ctx.loadFromPe(std::move(pe), opts)) {
        return fail("AnalyzeContext::loadFromPe");
    }

    if (ctx.runSteps(1, kLastAnalyzeStep) < kLastAnalyzeStep) {
        return fail("analysis incomplete");
    }

    const idr::DWord proc_adr = findNamedProc(ctx);
    if (!proc_adr) {
        return fail("no named proc found");
    }

    idr::decompile::DecompileSession session(ctx);
    std::vector<idr::IdrString> body;
    try {
        body = session.decompileProc(proc_adr);
    } catch (const std::exception& ex) {
        std::fprintf(stderr, "decompile exception: %s\n", ex.what());
        return fail("decompileProc threw");
    }

    if (body.size() < 4) {
        return fail("decompile output too short");
    }
    if (!hasPascalBody(body)) {
        for (const idr::IdrString& line : body) {
            std::fprintf(stderr, "  %s\n", line.c_str());
        }
        return fail("expected begin/end and decompiled body lines");
    }

    std::printf(
        "decompile_proc_test OK: proc=%s lines=%zu sample=%s\n",
        idr::address::val2Str8(proc_adr).c_str(), body.size(), body.size() > 3 ? body[3].c_str() : "");
    return 0;
}
