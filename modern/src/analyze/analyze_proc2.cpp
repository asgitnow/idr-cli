#include "idr/analyze.h"

namespace idr {
namespace analyze {

void AnalyzeContext::analyzeProc2(DWord from_adr, bool add_arg, bool analyze_ret_type) {
    (void)add_arg;
    (void)analyze_ret_type;

    const int from_pos = adr2Pos(from_adr);
    if (from_pos < 0 || isFlagSet(cfPass2, from_pos)) {
        return;
    }
    if (isFlagSet(cfImport, from_pos) || isFlagSet(cfEmbedded, from_pos)) {
        return;
    }

    setFlag(cfPass2 | cfPass, from_pos);

    InfoRec* rec = getInfoRecByAdr(from_adr);
    if (!rec) {
        return;
    }

    disasm::DisInfo dis{};
    int cur_pos = from_pos;
    DWord cur_adr = from_adr;
    const int proc_size = getProcSize(from_adr);

    while (cur_adr < codeBase() + totalSize()) {
        if (proc_size > 0 && static_cast<int>(cur_adr - from_adr) >= proc_size) {
            break;
        }
        const int instr_len =
            disasm_.Disassemble(code() + cur_pos, static_cast<std::int64_t>(cur_adr), &dis, nullptr);
        if (instr_len <= 0) {
            ++cur_pos;
            ++cur_adr;
            continue;
        }
        if (dis.Ret) {
            break;
        }
        cur_pos += instr_len;
        cur_adr += instr_len;
    }
}

}  // namespace analyze
}  // namespace idr
