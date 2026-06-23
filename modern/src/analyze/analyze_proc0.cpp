#include "idr/analyze.h"
#include "analyze_util.h"

namespace idr {
namespace analyze {

void AnalyzeContext::analyzeProcInitial(DWord from_adr) {
    const int from_pos = adr2Pos(from_adr);
    if (from_pos < 0) {
        return;
    }
    if (isFlagSet(cfPass0, from_pos) || isFlagSet(cfEmbedded, from_pos) || isFlagSet(cfExport, from_pos)) {
        return;
    }

    setFlag(cfProcStart | cfPass0, from_pos);
    if (isFlagSet(cfImport, from_pos)) {
        return;
    }

    disasm::DisInfo dis_info{};
    int cur_pos = from_pos;
    DWord cur_adr = from_adr;
    const DWord limit = codeBase() + totalSize();

    while (cur_adr < limit && !cancelled()) {
        if (isFlagSet(cfETable, cur_pos)) {
            const int num = *reinterpret_cast<const int*>(code() + cur_pos);
            const int skip = 4 + 8 * num;
            if (num < 0 || cur_pos + skip > static_cast<int>(totalSize())) {
                ++cur_pos;
                ++cur_adr;
                continue;
            }
            cur_pos += skip;
            cur_adr = pos2Adr(cur_pos);
            continue;
        }

        const int remaining = static_cast<int>(totalSize()) - cur_pos;
        if (remaining <= 0) {
            break;
        }
        const int max_bytes = std::min(remaining, 0x64);
        const int instr_len = disasm_.Disassemble(code() + cur_pos, static_cast<std::int64_t>(cur_adr),
                                                    &dis_info, nullptr, max_bytes);
        if (instr_len <= 0 || instr_len > remaining) {
            ++cur_pos;
            ++cur_adr;
            continue;
        }

        setFlags(cfCode, cur_pos, instr_len);
        setFlag(cfInstruction, cur_pos);

        if (dis_info.Ret) {
            break;
        }

        if (dis_info.Call && isValidCodeAdr(dis_info.Immediate)) {
            const int target_pos = adr2Pos(dis_info.Immediate);
            if (target_pos >= 0 && !isFlagSet(cfProcStart, target_pos)) {
                setFlag(cfProcStart, target_pos);
            }
        }

        cur_pos += instr_len;
        cur_adr += instr_len;
    }
}

int AnalyzeContext::getProcSize(DWord from_adr) {
    return queryProcSize(*this, from_adr);
}

int AnalyzeContext::isTryBegin(DWord from_adr, DWord* end_adr) {
    return queryIsTryBegin(*this, from_adr, end_adr);
}

int AnalyzeContext::isTryBegin0(DWord from_adr, DWord* end_adr) {
    return queryIsTryBegin0(*this, from_adr, end_adr);
}

int AnalyzeContext::getNearestUpInstruction(int pos) {
    return queryNearestUpInstruction(*this, pos);
}

int AnalyzeContext::getNearestUpPrefixFs(int pos) {
    return queryNearestUpPrefixFs(*this, pos);
}

int AnalyzeContext::getNearestDownInstruction(int from_pos, const char* instruction) {
    return queryNearestDownInstruction(*this, from_pos, instruction);
}

int AnalyzeContext::getNearestUpInstruction1(int from_pos, int to_pos, const char* instruction) {
    return queryNearestUpInstruction1(*this, from_pos, to_pos, instruction);
}

int AnalyzeContext::getNearestUpInstruction2(int from_pos, int to_pos, const char* inst1, const char* inst2) {
    return queryNearestUpInstruction2(*this, from_pos, to_pos, inst1, inst2);
}

void AnalyzeContext::analyzeProc(int pass, DWord proc_adr) {
    switch (pass) {
        case 0:
            analyzeProcInitial(proc_adr);
            break;
        case 1:
            analyzeProc1(proc_adr, 0, 0, 0, false);
            break;
        case 2:
            analyzeProc2(proc_adr, true, true);
            break;
        default:
            break;
    }
}

}  // namespace analyze
}  // namespace idr
