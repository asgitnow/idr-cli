#include "idr/kb.h"

namespace idr {

bool MatchCode(BYTE* code, ProcInfo* p_info) {
    if (!code || !p_info) {
        return false;
    }

    const DWORD dump_sz = p_info->DumpSz;
    if (dump_sz < 2) {
        return false;
    }

    BYTE* dump = p_info->Dump;
    BYTE* relocs = dump + dump_sz;

    if (dump_sz == 5 && dump[0] == 0xE9 && relocs[1] == 0xFF) {
        return false;
    }
    if (dump_sz == 6 && dump[0] == 0xE8 && relocs[1] == 0xFF && dump[5] == 0xC3) {
        return false;
    }

    for (DWORD n = 0; n < dump_sz;) {
        if (relocs[n] == 0xFF) {
            n += 4;
            continue;
        }
        if (code[n] != dump[n]) {
            return false;
        }
        ++n;
    }

    return true;
}

}  // namespace idr
