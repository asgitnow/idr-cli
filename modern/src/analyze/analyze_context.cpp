#include "idr/analyze.h"

#include <core/flags.h>
#include <cstring>

namespace idr {
namespace analyze {

namespace {

constexpr struct {
    const char* name;
    DWord imp_adr;
} kLegacySysProcs[] = {
    {"@HandleFinally", 0},
    {"@HandleAnyException", 0},
    {"@HandleOnException", 0},
    {"@HandleAutoException", 0},
    {"@RunError", 0},
    {"@Halt0", 0},
    {"@AbstractError", 0},
    {nullptr, 0},
};

constexpr struct {
    const char* name;
    DWord imp_adr;
} kLegacySysInitProcs[] = {
    {"@InitExe", 0},
    {"@InitLib", 0},
    {nullptr, 0},
};

IdrString kbPathForVersion(int version, const IdrString& kb_dir, const IdrString& custom) {
    if (!custom.empty()) {
        return custom;
    }
    return kb_dir + "/syskb" + std::to_string(version) + ".bin";
}

}  // namespace

AnalyzeContext::AnalyzeContext() {
    for (const auto* p = kLegacySysProcs; p->name; ++p) {
        sys_procs_.push_back({p->name, p->imp_adr});
    }
    for (const auto* p = kLegacySysInitProcs; p->name; ++p) {
        sys_init_procs_.push_back({p->name, p->imp_adr});
    }
}

AnalyzeContext::~AnalyzeContext() {
    kb_.Close();
}

void AnalyzeContext::reportProgress(int step, const char* detail) const {
    if (progress_) {
        progress_(step, kLastAnalyzeStep, stepName(step), detail ? detail : "");
    }
}

int AnalyzeContext::adr2Pos(DWord adr) const {
    return pe_.adr2Pos(adr);
}

DWord AnalyzeContext::pos2Adr(int pos) const {
    return pe_.pos2Adr(pos);
}

bool AnalyzeContext::isValidImageAdr(DWord adr) const {
    return pe_.isValidImageAdr(adr);
}

bool AnalyzeContext::isValidCodeAdr(DWord adr) const {
    return adr2Pos(adr) >= 0;
}

bool AnalyzeContext::isFlagSet(DWord flag, int pos) const {
    return flags::isSet(flags_.data(), static_cast<int>(flags_.size()), flag, pos);
}

void AnalyzeContext::setFlag(DWord flag, int pos) {
    flags::set(flags_.data(), static_cast<int>(flags_.size()), flag, pos);
}

void AnalyzeContext::setFlags(DWord flag, int pos, int num) {
    flags::setRange(flags_.data(), static_cast<int>(flags_.size()), flag, pos, num);
}

void AnalyzeContext::clearFlag(DWord flag, int pos) {
    flags::clear(flags_.data(), static_cast<int>(flags_.size()), flag, pos);
}

int AnalyzeContext::countFlags(DWord flag) const {
    int count = 0;
    for (DWord f : flags_) {
        if ((f & flag) != 0) {
            ++count;
        }
    }
    return count;
}

InfoRec* AnalyzeContext::getInfoRec(int pos) {
    return infos_.get(pos);
}

InfoRec* AnalyzeContext::getInfoRecByAdr(DWord adr) {
    return infos_.getByAddress(adr, pe_.segments());
}

InfoRec* AnalyzeContext::getOrCreateInfoRec(int pos, std::uint8_t kind) {
    if (InfoRec* existing = infos_.get(pos)) {
        return existing;
    }
    return infos_.create(pos, kind);
}

void AnalyzeContext::applyVmtConstants(int version) {
    setVmtConstants(&vmt_, version);
}

void AnalyzeContext::bindSysProcImports() {
    for (const ImportNameRec& imp : pe_.imports()) {
        for (SysProcEntry& sp : sys_procs_) {
            if (sp.imp_adr) {
                continue;
            }
            if (imp.name.find(sp.name) != IdrString::npos) {
                sp.imp_adr = imp.address;
                break;
            }
        }
    }
}

void AnalyzeContext::markImportThunks() {
    for (const ImportNameRec& imp : pe_.imports()) {
        const int pos = adr2Pos(imp.address);
        if (pos < 0) {
            continue;
        }
        setFlag(cfImport, pos);
        setFlags(cfCode, pos, 6);
    }
}

bool AnalyzeContext::loadFromPe(PeImage image, const AnalyzeLoadOptions& opts) {
    pe_ = std::move(image);
    if (!pe_.code() || pe_.totalSize() == 0) {
        return false;
    }

    flags_.assign(pe_.totalSize(), cfUndef);
    infos_.resize(pe_.totalSize());
    markImportThunks();
    bindSysProcImports();

    delphi_version_ = opts.delphi_version_hint;
    if (delphi_version_ <= 0) {
        delphi_version_ = pe_.detectDelphiVersion(opts.kb_dir);
    }
    if (delphi_version_ <= 0) {
        return false;
    }

    const IdrString kb_path = kbPathForVersion(delphi_version_, opts.kb_dir, opts.kb_path);
    if (!kb_.Open(kb_path.c_str())) {
        return false;
    }

    applyVmtConstants(delphi_version_);
    disasm_.Init();

    IdrString dpr = opts.dpr_name;
    if (dpr.empty()) {
        const IdrString path = pe_.sourcePath();
        const auto slash = path.find_last_of("/\\");
        const auto dot = path.find_last_of('.');
        const std::size_t start = slash == IdrString::npos ? 0 : slash + 1;
        const std::size_t end = dot == IdrString::npos || dot <= start ? path.size() : dot;
        dpr = path.substr(start, end - start);
    }

    units_ = pe_.loadUnits(delphi_version_, dpr);
    return true;
}

bool AnalyzeContext::restoreFromIdp(PeImage image,
                                    std::vector<DWord> flags,
                                    std::vector<std::unique_ptr<InfoRec>> info_slots,
                                    std::vector<UnitRec> units,
                                    int delphi_version,
                                    const AnalyzeLoadOptions& opts) {
    pe_ = std::move(image);
    if (!pe_.code() || pe_.totalSize() == 0 || flags.size() != pe_.totalSize()) {
        return false;
    }

    flags_ = std::move(flags);
    infos_.clear();
    infos_.resize(pe_.totalSize());
    for (std::size_t pos = 0; pos < info_slots.size(); ++pos) {
        if (info_slots[pos]) {
            infos_.set(static_cast<int>(pos), std::move(info_slots[pos]));
        }
    }
    units_ = std::move(units);

    delphi_version_ = delphi_version;
    if (delphi_version_ <= 0) {
        return false;
    }

    const IdrString kb_path = kbPathForVersion(delphi_version_, opts.kb_dir, opts.kb_path);
    if (!kb_.Open(kb_path.c_str())) {
        return false;
    }

    applyVmtConstants(delphi_version_);
    disasm_.Init();
    return true;
}

int AnalyzeContext::runSteps(int from_step, int to_step) {
    cancel_requested_ = false;
    int last = 0;

    auto run = [&](int step, auto fn) {
        if (step < from_step || step > to_step || cancelled()) {
            return;
        }
        reportProgress(step, stepName(step));
        fn();
        last = step;
    };

    run(1, [&] { strapSysProcs(); });
    run(2, [&] {
        if (delphi_version_ != 2) {
            findRTTIs();
        }
    });
    run(3, [&] {
        if (delphi_version_ == 2) {
            findVMTs2();
        } else {
            findVMTs();
        }
    });
    run(4, [&] { strapVMTs(); });
    run(5, [&] { scanCode(); });
    run(6, [&] { scanVMTs(); });
    run(7, [&] { scanConsts(); });
    run(8, [&] { scanGetSetStoredProcs(); });
    run(9, [&] { findStrings(); });
    run(10, [&] { analyzeCode1(); });
    run(11, [&] { scanCode1(); });
    run(12, [&] { propagateClassProps(); });
    run(13, [&] { findTypeFields(); });
    run(14, [&] { findPrototypes(); });
    run(15, [&] { analyzeCode2(true); });
    run(16, [&] { analyzeDC(); });
    run(17, [&] { analyzeCode2(false); });
    run(18, [&] { analyzeDC(); });
    run(19, [&] { analyzeCode2(false); });

    return last;
}

}  // namespace analyze
}  // namespace idr
