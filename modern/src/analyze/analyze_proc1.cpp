#include "idr/analyze.h"
#include "analyze_util.h"

#include "kb/kb_util.h"

#include <core/flags.h>

namespace idr {
namespace analyze {

void AnalyzeContext::analyzeProc1(DWord from_adr, char xref_type, DWord xref_adr, int xref_ofs, bool maybe_emb) {
    const int from_pos = adr2Pos(from_adr);
    if (from_pos < 0 || isFlagSet(cfEmbedded, from_pos)) {
        return;
    }

    InfoRec* rec = getInfoRecByAdr(from_adr);
    if (rec && rec->type.find("class of ") == 0) {
        return;
    }
    if (!rec) {
        rec = getOrCreateInfoRec(from_pos, ikRefine);
    } else if (rec->kind == ikUnknown || rec->kind == ikData) {
        rec->kind = ikRefine;
        rec->ensurePayloadForKind();
    }

    if (xref_adr) {
        rec->addXref(xref_type, xref_adr, xref_ofs);
        setFlag(cfProcStart, adr2Pos(xref_adr));
    }

    if (isFlagSet(cfImport, from_pos) || isFlagSet(cfPass1, from_pos)) {
        return;
    }

    if (!isFlagSet(cfPass0, from_pos)) {
        analyzeProcInitial(from_adr);
    }
    setFlag(cfProcStart | cfPass1, from_pos);

    if (maybe_emb && rec->procInfo() && !(rec->procInfo()->flags & PF_EMBED)) {
        rec->procInfo()->flags |= PF_MAYBEEMBED;
    }

    const int proc_size = getProcSize(from_adr);
    if (rec->procInfo()) {
        rec->procInfo()->proc_size = proc_size;
    }

    disasm::DisInfo dis{};
    int cur_pos = from_pos;
    DWord cur_adr = from_adr;
    const DWord end_adr = from_adr + static_cast<DWord>(proc_size > 0 ? proc_size : codeSize());

    while (cur_adr < end_adr && cur_adr < codeBase() + totalSize() && !cancelled()) {
        if (isFlagSet(cfETable, cur_pos)) {
            const int num = *reinterpret_cast<const int*>(code() + cur_pos);
            cur_pos += 4 + 8 * num;
            cur_adr = pos2Adr(cur_pos);
            continue;
        }

        const int instr_len =
            disasm_.Disassemble(code() + cur_pos, static_cast<std::int64_t>(cur_adr), &dis, nullptr);
        if (instr_len <= 0) {
            ++cur_pos;
            ++cur_adr;
            continue;
        }

        setFlags(cfCode, cur_pos, instr_len);
        setFlag(cfInstruction, cur_pos);

        if (dis.Ret) {
            break;
        }

        if (dis.Call && isValidCodeAdr(dis.Immediate)) {
            const DWord target = dis.Immediate;
            const int target_pos = adr2Pos(target);
            if (target_pos >= 0) {
                if (!isFlagSet(cfProcStart, target_pos)) {
                    setFlag(cfProcStart, target_pos);
                }
                rec->addXref('C', from_adr, static_cast<int>(cur_adr - from_adr));
                InfoRec* callee = getOrCreateInfoRec(target_pos, ikRefine);
                callee->addXref('C', from_adr, static_cast<int>(cur_adr - from_adr));
            }
        }

        cur_pos += instr_len;
        cur_adr += instr_len;
    }
}

}  // namespace analyze
}  // namespace idr
