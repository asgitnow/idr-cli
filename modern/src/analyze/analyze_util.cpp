#include "analyze_util.h"

#include "idr/kb.h"
#include "kb/kb_util.h"

#include <cstring>

namespace idr {
namespace analyze {

namespace {

constexpr int kMaxDisassemble = 250000;

}  // namespace

int queryEstimateProcSize(AnalyzeContext& ctx, DWord from_adr) {
    const int from_pos = ctx.adr2Pos(from_adr);
    if (from_pos < 0) {
        return 0;
    }
    if (ctx.isFlagSet(cfImport, from_pos)) {
        return 1;
    }

    int cur_pos = from_pos;
    DWord cur_adr = from_adr;
    DWord last_adr = 0;

    for (int row = 0; row < kMaxDisassemble; ++row) {
        if (ctx.isFlagSet(cfETable, cur_pos)) {
            const int num = *reinterpret_cast<const int*>(ctx.code() + cur_pos);
            cur_pos += 4 + 8 * num;
            cur_adr += 4 + 8 * num;
            continue;
        }

        const Byte b1 = ctx.code()[cur_pos];
        const Byte b2 = ctx.code()[cur_pos + 1];
        if (!b1 && !b2 && !last_adr) {
            break;
        }

        disasm::DisInfo dis{};
        const int instr_len =
            ctx.disasm().Disassemble(ctx.code() + cur_pos, static_cast<std::int64_t>(cur_adr), &dis, nullptr);
        if (instr_len <= 0) {
            ++cur_pos;
            ++cur_adr;
            continue;
        }

        if (cur_adr >= last_adr) {
            last_adr = 0;
        }
        if (dis.Ret) {
            cur_adr += instr_len;
            break;
        }
        cur_pos += instr_len;
        cur_adr += instr_len;
    }

    return static_cast<int>(cur_adr - from_adr);
}

int queryProcSize(AnalyzeContext& ctx, DWord from_adr) {
    InfoRec* rec = ctx.getInfoRecByAdr(from_adr);
    if (rec && rec->procInfo() && rec->procInfo()->proc_size > 0) {
        return rec->procInfo()->proc_size;
    }
    return queryEstimateProcSize(ctx, from_adr);
}

IdrString queryClsName(const AnalyzeContext& ctx, DWord adr) {
    if (InfoRec* rec = const_cast<AnalyzeContext&>(ctx).getInfoRecByAdr(adr)) {
        if (rec->kind == 0x23 && rec->hasName()) {  // ikVMT
            return rec->getName();
        }
    }
    const int vmt_pos = ctx.adr2Pos(adr);
    if (vmt_pos < 0) {
        return {};
    }
    const DWord name_adr =
        *reinterpret_cast<const DWord*>(ctx.code() + vmt_pos - ctx.vmt().self_ptr + ctx.vmt().class_name);
    const int name_pos = ctx.adr2Pos(name_adr);
    if (name_pos < 0) {
        return {};
    }
    const Byte len = ctx.code()[name_pos];
    if (len == 0 || len > 200) {
        return {};
    }
    return IdrString(reinterpret_cast<const char*>(ctx.code() + name_pos + 1), len);
}

IdrString queryTypeName(const AnalyzeContext& ctx, DWord type_adr) {
    const int pos = ctx.adr2Pos(type_adr);
    if (pos < 0) {
        return {};
    }
    const Byte len = ctx.code()[pos + 1];
    if (len == 0 || len > 200) {
        return {};
    }
    return IdrString(reinterpret_cast<const char*>(ctx.code() + pos + 2), len);
}

int queryClassSize(const AnalyzeContext& ctx, DWord class_adr) {
    if (!ctx.isValidImageAdr(class_adr)) {
        return 0;
    }
    const int vmt_pos = ctx.adr2Pos(class_adr);
    if (vmt_pos < 0) {
        return 0;
    }
    const int pos = vmt_pos - ctx.vmt().self_ptr + ctx.vmt().instance_size;
    if (pos < 0 || pos + static_cast<int>(sizeof(int)) > static_cast<int>(ctx.totalSize())) {
        return 0;
    }
    const int size = *reinterpret_cast<const int*>(ctx.code() + pos);
    if (ctx.delphiVersion() >= 2009) {
        return size - 4;
    }
    return size;
}

DWord queryParentAdr(const AnalyzeContext& ctx, DWord vmt_adr) {
    const int pos = ctx.adr2Pos(vmt_adr) + ctx.vmt().parent;
    if (pos < 0) {
        return 0;
    }
    return *reinterpret_cast<const DWord*>(ctx.code() + pos);
}

DWord queryStopAt(const AnalyzeContext& ctx, DWord class_vmt) {
    DWord adr = class_vmt;
    for (int depth = 0; depth < 64; ++depth) {
        const DWord parent = queryParentAdr(ctx, adr);
        if (!parent || !ctx.isValidImageAdr(parent)) {
            return adr;
        }
        adr = parent;
    }
    return adr;
}

DWord queryVmtSlotStopAt(const AnalyzeContext& ctx, DWord vmt_adr) {
    const auto& vmt = ctx.vmt();
    DWord stop_at = ctx.codeBase() + ctx.totalSize();
    const int base_pos = ctx.adr2Pos(vmt_adr);
    if (base_pos < 0) {
        return stop_at;
    }

    int start_off = vmt.intf_table;
    int end_off = vmt.instance_size;
    if (ctx.delphiVersion() == 2) {
        start_off = vmt.init_table;
    }

    int pos = base_pos + start_off;
    for (int off = start_off; off != end_off; off += 4, pos += 4) {
        if (pos < 0 || pos + 4 > static_cast<int>(ctx.totalSize())) {
            break;
        }
        const DWord pointer = *reinterpret_cast<const DWord*>(ctx.code() + pos);
        if (pointer >= vmt_adr && pointer < stop_at) {
            stop_at = pointer;
        }
    }
    return stop_at;
}

bool queryStrapCheck(AnalyzeContext& ctx, int pos, ProcInfo* proc_info) {
    if (!proc_info || pos < 0) {
        return false;
    }
    return MatchCode(ctx.code() + pos, proc_info);
}

int queryIsTryBegin(AnalyzeContext& ctx, DWord from_adr, DWord* end_adr) {
    (void)ctx;
    (void)from_adr;
    if (end_adr) {
        *end_adr = 0;
    }
    return 0;
}

int queryIsTryBegin0(AnalyzeContext& ctx, DWord from_adr, DWord* end_adr) {
    return queryIsTryBegin(ctx, from_adr, end_adr);
}

int queryNearestUpInstruction(AnalyzeContext& ctx, int pos) {
    (void)ctx;
    return pos;
}

int queryNearestUpPrefixFs(AnalyzeContext& ctx, int pos) {
    (void)ctx;
    return pos;
}

int queryNearestDownInstruction(AnalyzeContext& ctx, int from_pos, const char* instruction) {
    (void)instruction;
    return from_pos;
}

int queryNearestUpInstruction1(AnalyzeContext& ctx, int from_pos, int to_pos, const char* instruction) {
    (void)ctx;
    (void)instruction;
    return to_pos;
}

int queryNearestUpInstruction2(AnalyzeContext& ctx, int from_pos, int to_pos, const char* inst1,
                             const char* inst2) {
    (void)ctx;
    (void)inst1;
    (void)inst2;
    return to_pos;
}

MethodRec* queryMethodInfo(AnalyzeContext& ctx, DWord class_adr, char kind, int method_ofs) {
    InfoRec* rec = ctx.getInfoRecByAdr(class_adr);
    if (!rec || !rec->vmtInfo()) {
        return nullptr;
    }
    for (MethodRec& m : rec->vmtInfo()->methods) {
        if (m.kind == kind && m.id == method_ofs) {
            return &m;
        }
    }
    return nullptr;
}

}  // namespace analyze
}  // namespace idr
