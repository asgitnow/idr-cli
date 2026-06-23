#include "idr/analyze.h"
#include "idr/export.h"

#include <cstdio>
#include <cstring>
#include <string>

namespace {

std::string repoRoot() {
#ifdef IDR_REPO_ROOT
    return IDR_REPO_ROOT;
#else
    const char* env = std::getenv("IDR_REPO_ROOT");
    return env ? env : "..";
#endif
}

int fail(const char* msg) {
    std::fprintf(stderr, "export_idp_test FAIL: %s\n", msg);
    return 1;
}

bool loadAnalyzedContext(idr::analyze::AnalyzeContext* ctx) {
    const std::string pe = repoRoot() + "/bin/Idr.exe";
    const std::string kb_dir = repoRoot();

    idr::PeImage image;
    idr::PeLoadOptions pe_opts{};
    pe_opts.resolve_delphi_entry = false;
    pe_opts.delphi_version_hint = 7;
    if (!image.loadFromFile(pe, pe_opts)) {
        return false;
    }

    idr::analyze::AnalyzeLoadOptions load_opts{};
    load_opts.kb_dir = kb_dir;
    load_opts.delphi_version_hint = 7;
    if (!ctx->loadFromPe(std::move(image), load_opts)) {
        return false;
    }

    return ctx->runSteps(1, idr::analyze::kLastAnalyzeStep) == idr::analyze::kLastAnalyzeStep;
}

}  // namespace

int main() {
    idr::analyze::AnalyzeContext ctx;
    if (!loadAnalyzedContext(&ctx)) {
        return fail("failed to analyze Idr.exe");
    }

    const int infos_before = ctx.infos().countNonNull();
    const int units_before = ctx.unitsNum();
    if (infos_before < 100 || units_before <= 0) {
        return fail("unexpected analyze stats");
    }

    const std::string idp_path = repoRoot() + "/modern/build/test_export_Idr.idp";
    if (!idr::export_fmt::writeIdp(ctx, idp_path)) {
        return fail("writeIdp failed");
    }

    int delphi_version = 0;
    if (!idr::export_fmt::peekIdpSummary(idp_path, &delphi_version) || delphi_version != 7) {
        return fail("peekIdpSummary failed");
    }

    idr::analyze::AnalyzeContext loaded;
    idr::analyze::AnalyzeLoadOptions load_opts{};
    load_opts.kb_dir = repoRoot();
    load_opts.delphi_version_hint = 7;
    if (!idr::export_fmt::readIdp(loaded, idp_path, load_opts)) {
        return fail("readIdp failed");
    }

    if (loaded.delphiVersion() != 7) {
        return fail("delphi version mismatch after read");
    }
    if (loaded.infos().countNonNull() != infos_before) {
        return fail("infos count mismatch after round-trip");
    }
    if (loaded.unitsNum() != units_before) {
        return fail("units count mismatch after round-trip");
    }
    if (loaded.countFlags(cfProcStart) != ctx.countFlags(cfProcStart)) {
        return fail("procStart flag count mismatch after round-trip");
    }

    std::vector<TypeRec> types_before;
    const int types_count = idr::export_fmt::collectIdpTypes(ctx, &types_before);
    if (types_count < 50) {
        return fail("unexpected IDP types count before write");
    }

    std::vector<TypeRec> types_after;
    if (idr::export_fmt::collectIdpTypes(loaded, &types_after) != types_count) {
        return fail("IDP types count mismatch after round-trip");
    }

    const int class_nodes = idr::export_fmt::countIdpClassTreeNodes(ctx);
    if (class_nodes < 50) {
        return fail("unexpected IDP class tree node count");
    }
    if (idr::export_fmt::countIdpClassTreeNodes(loaded) != class_nodes) {
        return fail("IDP class tree node count mismatch after round-trip");
    }

    const std::string lst_path = repoRoot() + "/modern/build/test_idp_roundtrip.lst";
    if (!idr::export_fmt::writeLst(loaded, lst_path)) {
        return fail("writeLst from IDP failed");
    }

    FILE* f = std::fopen(lst_path.c_str(), "rb");
    if (!f) {
        return fail("round-trip LST missing");
    }
    std::fseek(f, 0, SEEK_END);
    const long lst_size = std::ftell(f);
    std::fclose(f);
    if (lst_size < 1024) {
        return fail("round-trip LST too small");
    }

    std::printf("export_idp_test OK: %s (round-trip infos=%d units=%d types=%d class_nodes=%d)\n", idp_path.c_str(),
                infos_before, units_before, types_count, class_nodes);
    return 0;
}
