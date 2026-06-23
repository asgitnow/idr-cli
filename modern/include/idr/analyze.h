#pragma once

// Analysis pipeline (Phase 6: T-060..T-066).
//
// Replaces legacy globals (Code, Flags, Infos, KnowledgeBase, Units, …) and
// TAnalyzeThread / SendMessage progress with a single AnalyzeContext passed
// through all steps. No module-level mutable analysis state.

#include "idr/disasm.h"
#include "idr/info.h"
#include "idr/kb.h"
#include "idr/pe.h"
#include "idr/types.h"

#include <cstdint>
#include <functional>
#include <memory>
#include <vector>

namespace idr {
namespace analyze {

constexpr int kLastAnalyzeStep = 19;
constexpr int kAnalyzeStepCount = kLastAnalyzeStep;

const char* stepName(int step);

struct VmtConstants {
    int self_ptr = -0x4C;
    int intf_table = -0x48;
    int auto_table = -0x44;
    int init_table = -0x40;
    int type_info = -0x3C;
    int field_table = -0x38;
    int method_table = -0x34;
    int dynamic_table = -0x30;
    int class_name = -0x2C;
    int instance_size = -0x28;
    int parent = -0x24;
    int destroy = -4;
};

struct AnalyzeLoadOptions {
    IdrString kb_path;
    int delphi_version_hint = 0;
    IdrString kb_dir;
    IdrString dpr_name;
};

using ProgressCallback = std::function<void(int step, int total, const char* label, const char* detail)>;

class AnalyzeContext {
public:
    AnalyzeContext();
    ~AnalyzeContext();

    AnalyzeContext(const AnalyzeContext&) = delete;
    AnalyzeContext& operator=(const AnalyzeContext&) = delete;

    bool loadFromPe(PeImage image, const AnalyzeLoadOptions& opts);
    bool restoreFromIdp(PeImage image,
                        std::vector<DWord> flags,
                        std::vector<std::unique_ptr<InfoRec>> info_slots,
                        std::vector<UnitRec> units,
                        int delphi_version,
                        const AnalyzeLoadOptions& opts);

    void setProgressCallback(ProgressCallback cb) { progress_ = std::move(cb); }
    void requestCancel() { cancel_requested_ = true; }
    bool cancelled() const { return cancel_requested_; }

    const PeImage& pe() const { return pe_; }
    PeImage& pe() { return pe_; }
    const Byte* code() const { return pe_.code(); }
    Byte* code() { return const_cast<Byte*>(pe_.code()); }
    DWord codeSize() const { return pe_.codeSize(); }
    DWord codeBase() const { return pe_.codeBase(); }
    DWord totalSize() const { return pe_.totalSize(); }
    DWord entryPoint() const { return pe_.entryPoint(); }
    DWord imageBase() const { return pe_.imageBase(); }
    const std::vector<SegmentInfo>& segments() const { return pe_.segments(); }

    int adr2Pos(DWord adr) const;
    DWord pos2Adr(int pos) const;
    bool isValidImageAdr(DWord adr) const;
    bool isValidCodeAdr(DWord adr) const;

    DWord* flags() { return flags_.data(); }
    const DWord* flags() const { return flags_.data(); }
    bool isFlagSet(DWord flag, int pos) const;
    void setFlag(DWord flag, int pos);
    void setFlags(DWord flag, int pos, int num);
    void clearFlag(DWord flag, int pos);
    int countFlags(DWord flag) const;

    InfoStore& infos() { return infos_; }
    const InfoStore& infos() const { return infos_; }
    InfoRec* getInfoRec(int pos);
    InfoRec* getInfoRecByAdr(DWord adr);
    InfoRec* getOrCreateInfoRec(int pos, std::uint8_t kind);

    KnowledgeBase& kb() { return kb_; }
    const KnowledgeBase& kb() const { return kb_; }
    disasm::MDisasm& disasm() { return disasm_; }
    std::vector<UnitRec>& units() { return units_; }
    const std::vector<UnitRec>& units() const { return units_; }
    int delphiVersion() const { return delphi_version_; }
    int unitsNum() const { return static_cast<int>(units_.size()); }
    const VmtConstants& vmt() const { return vmt_; }

    void reportProgress(int step, const char* detail = nullptr) const;

    int getProcSize(DWord from_adr);
    int isTryBegin(DWord from_adr, DWord* end_adr);
    int isTryBegin0(DWord from_adr, DWord* end_adr);
    int getNearestUpInstruction(int pos);
    int getNearestUpPrefixFs(int pos);
    int getNearestDownInstruction(int from_pos, const char* instruction);
    int getNearestUpInstruction1(int from_pos, int to_pos, const char* instruction);
    int getNearestUpInstruction2(int from_pos, int to_pos, const char* inst1, const char* inst2);

    // Steps 1–5
    void strapSysProcs();
    void findRTTIs();
    void findVMTs();
    void findVMTs2();
    void strapVMTs();
    void scanCode();

    // Steps 6–19
    void scanVMTs();
    void scanConsts();
    void scanGetSetStoredProcs();
    void findStrings();
    void analyzeCode1();
    void scanCode1();
    void propagateClassProps();
    void findTypeFields();
    void findPrototypes();
    void analyzeCode2(bool with_args);
    void analyzeDC();
    void clearPassFlags();

    // VMT / proc primitives
    void strapProc(int pos, int proc_idx, ProcInfo* proc_info, bool use_fixups, int proc_size);
    void strapVmt(int pos, int const_id, ConstInfo* const_info);
    void scanFieldTable(DWord adr);
    void scanMethodTable(DWord adr, const IdrString& class_name);
    void scanVirtualTable(DWord adr);
    void scanDynamicTable(DWord adr);
    void scanInitTable(DWord adr);
    void scanIntfTable(DWord adr);
    void scanAutoTable(DWord adr);
    void analyzeMethodTable(int pass, DWord adr, const bool* terminated);
    void analyzeDynamicTable(int pass, DWord adr, const bool* terminated);
    void analyzeVirtualTable(int pass, DWord adr, const bool* terminated);
    void propagateVmtNames(DWord adr);

    void analyzeProc(int pass, DWord proc_adr);
    void analyzeProcInitial(DWord from_adr);
    void analyzeProc1(DWord from_adr, char xref_type, DWord xref_adr, int xref_ofs, bool maybe_emb);
    void analyzeProc2(DWord from_adr, bool add_arg, bool analyze_ret_type);
    void analyzeArguments(DWord from_adr);

    int runSteps(int from_step, int to_step);

private:
    void applyVmtConstants(int version);
    void bindSysProcImports();
    void markImportThunks();

    PeImage pe_;
    KnowledgeBase kb_;
    disasm::MDisasm disasm_;
    InfoStore infos_;
    std::vector<DWord> flags_;
    std::vector<UnitRec> units_;
    VmtConstants vmt_;

    struct SysProcEntry {
        const char* name;
        DWord imp_adr{};
    };
    std::vector<SysProcEntry> sys_procs_;
    std::vector<SysProcEntry> sys_init_procs_;

    int delphi_version_{};
    bool cancel_requested_{false};
    ProgressCallback progress_;
};

inline int runFullAnalysis(AnalyzeContext& ctx) {
    return ctx.runSteps(1, kLastAnalyzeStep);
}

void setVmtConstants(VmtConstants* vmt, int delphi_version);

}  // namespace analyze
}  // namespace idr
