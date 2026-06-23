#include "idr/analyze.h"
#include "analyze_util.h"
#include "kb/kb_util.h"

namespace idr {
namespace analyze {

namespace {

constexpr std::uint8_t kFieldPublished = 0x01;
constexpr std::uint8_t kFieldPublic = 0x02;
constexpr int kMaxVmtTableEntries = 4096;

bool inBounds(const AnalyzeContext& ctx, int pos, int need = 1) {
    return pos >= 0 && pos + need <= static_cast<int>(ctx.totalSize());
}

}  // namespace

void AnalyzeContext::scanFieldTable(DWord adr) {
    if (!isValidImageAdr(adr)) {
        return;
    }
    InfoRec* rec = getInfoRecByAdr(adr);
    if (!rec || !rec->vmtInfo()) {
        return;
    }

    const DWord vmt_adr = adr - static_cast<DWord>(vmt_.self_ptr);
    const int vmt_pos = adr2Pos(vmt_adr);
    if (vmt_pos < 0 || !inBounds(*this, vmt_pos + vmt_.field_table, 4)) {
        return;
    }

    const DWord field_adr = *reinterpret_cast<const DWord*>(code() + vmt_pos + vmt_.field_table);
    if (!field_adr || !isValidImageAdr(field_adr)) {
        return;
    }

    int pos = adr2Pos(field_adr);
    if (!inBounds(*this, pos, 6)) {
        return;
    }
    const Word count = *reinterpret_cast<const Word*>(code() + pos);
    if (count > kMaxVmtTableEntries) {
        return;
    }
    pos += 2;
    const DWord types_tab = *reinterpret_cast<const DWord*>(code() + pos);
    pos += 4;

    for (int i = 0; i < count; ++i) {
        if (!inBounds(*this, pos, 7)) {
            break;
        }
        const int field_ofs = *reinterpret_cast<const int*>(code() + pos);
        pos += 4;
        const Word idx = *reinterpret_cast<const Word*>(code() + pos);
        pos += 2;
        const Byte len = code()[pos++];
        if (len > 200 || !inBounds(*this, pos, len)) {
            break;
        }
        const IdrString name(reinterpret_cast<const char*>(code() + pos), len);
        pos += len;

        const int types_pos = adr2Pos(types_tab);
        const int post = types_pos + 2 + 4 * idx;
        if (types_pos < 0 || !inBounds(*this, post, 4)) {
            continue;
        }
        const DWord class_adr = *reinterpret_cast<const DWord*>(code() + post);
        IdrString type_name;
        if (isFlagSet(cfImport, adr2Pos(class_adr))) {
            if (InfoRec* imp = getInfoRecByAdr(class_adr)) {
                type_name = imp->getName();
            }
        } else {
            DWord cls = class_adr;
            if (delphi_version_ == 2) {
                cls += static_cast<DWord>(vmt_.self_ptr);
            }
            type_name = queryClsName(*this, cls);
        }
        rec->vmtInfo()->addField(0, field_ofs, -1, name, type_name);
        (void)idx;
        (void)kFieldPublished;
    }
}

void AnalyzeContext::scanMethodTable(DWord adr, const IdrString& class_name) {
    if (!isValidImageAdr(adr)) {
        return;
    }
    const DWord vmt_adr = adr - static_cast<DWord>(vmt_.self_ptr);
    const int vmt_pos = adr2Pos(vmt_adr);
    if (vmt_pos < 0 || !inBounds(*this, vmt_pos + vmt_.method_table, 4)) {
        return;
    }

    const DWord method_adr = *reinterpret_cast<const DWord*>(code() + vmt_pos + vmt_.method_table);
    if (!method_adr || !isValidImageAdr(method_adr)) {
        return;
    }

    const int method_pos = adr2Pos(method_adr);
    if (!inBounds(*this, method_pos, 2)) {
        return;
    }
    const Word count = *reinterpret_cast<const Word*>(code() + method_pos);
    if (count > kMaxVmtTableEntries) {
        return;
    }

    int pos = method_pos + 2;
    for (int n = 0; n < count; ++n) {
        if (!inBounds(*this, pos, 7)) {
            break;
        }
        const int entry_pos = pos;
        const Word skip = *reinterpret_cast<const Word*>(code() + pos);
        pos += 2;
        const DWord code_adr = *reinterpret_cast<const DWord*>(code() + pos);
        pos += 4;
        const Byte len = code()[pos++];
        if (len > 200 || !inBounds(*this, pos, len)) {
            break;
        }
        const IdrString name(reinterpret_cast<const char*>(code() + pos), len);
        pos += len;

        if (code_adr && isValidCodeAdr(code_adr)) {
            if (InfoRec* proc = getOrCreateInfoRec(adr2Pos(code_adr), ikRefine)) {
                proc->setName(class_name + "." + name);
                proc->kind = ikProc;
            }
        }
        if (InfoRec* vmt_rec = getInfoRecByAdr(adr)) {
            if (vmt_rec->vmtInfo()) {
                vmt_rec->vmtInfo()->addMethod(false, 'M', -1, code_adr, class_name + "." + name);
            }
        }
        if (skip < 2) {
            break;
        }
        pos = entry_pos + skip;
        if (pos <= entry_pos) {
            break;
        }
    }
}

void AnalyzeContext::scanVirtualTable(DWord adr) {
    if (!isValidImageAdr(adr)) {
        return;
    }
    const IdrString cls_name = queryClsName(*this, adr);
    const DWord vmt_adr = adr - static_cast<DWord>(vmt_.self_ptr);
    const int vmt_pos = adr2Pos(vmt_adr);
    if (vmt_pos < 0) {
        return;
    }

    const DWord stop_at = queryVmtSlotStopAt(*this, vmt_adr);
    if (vmt_adr == stop_at) {
        return;
    }

    int pos = vmt_pos + vmt_.parent + 4;
    for (int m = vmt_.parent + 4;; m += 4, pos += 4) {
        if (!inBounds(*this, pos, 4)) {
            break;
        }
        if (pos2Adr(pos) == stop_at) {
            break;
        }
        const DWord proc_adr = *reinterpret_cast<const DWord*>(code() + pos);
        if (proc_adr == 0) {
            break;
        }
        if (InfoRec* vmt_rec = getInfoRecByAdr(adr)) {
            if (vmt_rec->vmtInfo()) {
                vmt_rec->vmtInfo()->addMethod(false, 'V', m, proc_adr, cls_name + ".virtual");
            }
        }
        if (m > 0x200) {
            break;
        }
    }
}

void AnalyzeContext::scanDynamicTable(DWord adr) {
    if (!isValidImageAdr(adr)) {
        return;
    }
    const DWord vmt_adr = adr - static_cast<DWord>(vmt_.self_ptr);
    const int vmt_pos = adr2Pos(vmt_adr);
    if (vmt_pos < 0 || !inBounds(*this, vmt_pos + vmt_.dynamic_table, 4)) {
        return;
    }

    const DWord dyn_adr = *reinterpret_cast<const DWord*>(code() + vmt_pos + vmt_.dynamic_table);
    if (!dyn_adr || !isValidImageAdr(dyn_adr)) {
        return;
    }

    int pos = adr2Pos(dyn_adr);
    if (!inBounds(*this, pos, 2)) {
        return;
    }
    const Word count = *reinterpret_cast<const Word*>(code() + pos);
    if (count > kMaxVmtTableEntries) {
        return;
    }
    pos += 2;
    const IdrString class_name = queryClsName(*this, adr);

    for (int i = 0; i < count; ++i) {
        if (!inBounds(*this, pos, 4)) {
            break;
        }
        const DWord proc_adr = *reinterpret_cast<const DWord*>(code() + pos);
        pos += 4;
        if (proc_adr && isValidCodeAdr(proc_adr)) {
            if (InfoRec* proc = getOrCreateInfoRec(adr2Pos(proc_adr), ikRefine)) {
                proc->setName(class_name + ".dynamic");
                proc->kind = ikProc;
            }
        }
    }
}

void AnalyzeContext::scanInitTable(DWord adr) {
    if (!isValidImageAdr(adr)) {
        return;
    }
    const DWord vmt_adr = adr - static_cast<DWord>(vmt_.self_ptr);
    const int vmt_pos = adr2Pos(vmt_adr);
    if (vmt_pos < 0 || !inBounds(*this, vmt_pos + vmt_.init_table, 4)) {
        return;
    }
    const DWord init_adr = *reinterpret_cast<const DWord*>(code() + vmt_pos + vmt_.init_table);
    if (!init_adr) {
        return;
    }
    const int init_pos = adr2Pos(init_adr);
    if (init_pos >= 0) {
        setFlag(cfData, init_pos);
    }
}

void AnalyzeContext::scanIntfTable(DWord adr) {
    (void)adr;
}

void AnalyzeContext::scanAutoTable(DWord adr) {
    (void)adr;
}

void AnalyzeContext::analyzeMethodTable(int pass, DWord adr, const bool* terminated) {
    const DWord vmt_adr = adr - static_cast<DWord>(vmt_.self_ptr);
    const int vmt_pos = adr2Pos(vmt_adr);
    if (vmt_pos < 0) {
        return;
    }
    const DWord method_adr = *reinterpret_cast<const DWord*>(code() + vmt_pos + vmt_.method_table);
    if (!method_adr) {
        return;
    }

    int pos = adr2Pos(method_adr);
    const Word count = *reinterpret_cast<const Word*>(code() + pos);
    pos += 2;

    for (int n = 0; n < count && !(terminated && *terminated); ++n) {
        const Word skip = *reinterpret_cast<const Word*>(code() + pos);
        const DWord proc_adr = *reinterpret_cast<const DWord*>(code() + pos + 2);
        analyzeProc(pass, proc_adr);
        pos += skip;
    }
}

void AnalyzeContext::analyzeDynamicTable(int pass, DWord adr, const bool* terminated) {
    const DWord vmt_adr = adr - static_cast<DWord>(vmt_.self_ptr);
    const int vmt_pos = adr2Pos(vmt_adr);
    if (vmt_pos < 0) {
        return;
    }
    const DWord dyn_adr = *reinterpret_cast<const DWord*>(code() + vmt_pos + vmt_.dynamic_table);
    if (!dyn_adr) {
        return;
    }

    int pos = adr2Pos(dyn_adr) + 2;
    const Word count = *reinterpret_cast<const Word*>(code() + adr2Pos(dyn_adr));
    for (int i = 0; i < count && !(terminated && *terminated); ++i, pos += 4) {
        const DWord proc_adr = *reinterpret_cast<const DWord*>(code() + pos);
        if (proc_adr) {
            analyzeProc(pass, proc_adr);
        }
    }
}

void AnalyzeContext::analyzeVirtualTable(int pass, DWord adr, const bool* terminated) {
    const DWord vmt_adr = adr - static_cast<DWord>(vmt_.self_ptr);
    int pos = adr2Pos(vmt_adr) + vmt_.parent + 4;
    for (int m = vmt_.parent + 4; !(terminated && *terminated); m += 4, pos += 4) {
        const DWord proc_adr = *reinterpret_cast<const DWord*>(code() + pos);
        if (!proc_adr) {
            break;
        }
        analyzeProc(pass, proc_adr);
        if (m > 0x200) {
            break;
        }
    }
}

void AnalyzeContext::propagateVmtNames(DWord adr) {
    const IdrString class_name = queryClsName(*this, adr);
    InfoRec* rec = getInfoRecByAdr(adr);
    if (!rec || !rec->vmtInfo()) {
        return;
    }
    for (MethodRec& m : rec->vmtInfo()->methods) {
        if (m.name.empty() && m.address) {
            m.name = class_name + ".method";
        }
    }
}

}  // namespace analyze
}  // namespace idr
