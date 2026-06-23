#include "idr/analyze.h"

#include <algorithm>
#include <cstring>

namespace idr {
namespace analyze {

namespace {

bool isValidName(const Byte* code, int len, int pos) {
    if (len <= 0 || len > 255) {
        return false;
    }
    if (pos + len >= 0) {
        for (int i = 0; i < len; ++i) {
            const char c = static_cast<char>(code[pos + 1 + i]);
            if (c < ' ' || c > '~') {
                return false;
            }
        }
    }
    return true;
}

}  // namespace

void AnalyzeContext::findRTTIs() {
    for (int i = 0; i < static_cast<int>(codeSize()) && !cancelled(); i += 4) {
        const DWord adr = *reinterpret_cast<const DWord*>(code() + i);
        if (!isValidImageAdr(adr) || adr != pos2Adr(i) + 4) {
            continue;
        }

        const Byte type_kind = code()[i + 4];
        if (type_kind == ikUnknown || type_kind > ikProcedure) {
            continue;
        }

        const Byte len = code()[i + 5];
        if (!isValidName(code(), len, i + 5)) {
            continue;
        }

        setFlag(cfRTTI, i);

        int n = i + 6 + len;
        switch (type_kind) {
            case ikInteger:
            case ikChar:
                n += 1 + 4 + 4;
                if (delphiVersion() >= 2010) {
                    n += *reinterpret_cast<const Word*>(code() + n);
                }
                setFlags(cfData, i, n - i);
                break;
            case ikClass:
                n += 4 + 4 + 2;
                if (delphiVersion() >= 2010) {
                    n += *reinterpret_cast<const Word*>(code() + n);
                }
                setFlags(cfData, i, n - i);
                break;
            default:
                setFlags(cfData, i, std::min(n - i + 16, static_cast<int>(totalSize()) - i));
                break;
        }
    }
}

void AnalyzeContext::findVMTs() {
    for (int i = 0; i < static_cast<int>(totalSize()) && !cancelled(); i += 4) {
        if (isFlagSet(cfCode | cfData, i)) {
            continue;
        }

        const DWord adr = *reinterpret_cast<const DWord*>(code() + i);
        if (!isValidImageAdr(adr) || pos2Adr(i) != adr + static_cast<DWord>(vmt_.self_ptr)) {
            continue;
        }

        const DWord class_name_adr = *reinterpret_cast<const DWord*>(code() + i + 0x20);
        if (!class_name_adr || !isValidImageAdr(class_name_adr)) {
            continue;
        }

        const int name_pos = adr2Pos(class_name_adr);
        if (name_pos < 0) {
            continue;
        }
        const Byte len = code()[name_pos];
        if (len == 0 || len > 200) {
            continue;
        }

        const IdrString type_name(reinterpret_cast<const char*>(code() + name_pos + 1), len);
        setFlags(cfData, name_pos, len + 1);

        InfoRec* rec = getOrCreateInfoRec(i, ikVMT);
        rec->ensurePayloadForKind();
        rec->kind = ikVMT;
        rec->setName(type_name);
        setFlag(cfData, i);
    }
}

void AnalyzeContext::findVMTs2() {
    findVMTs();
}

void AnalyzeContext::scanCode() {
    analyzeProc(0, entryPoint());

    for (int n = 0; n < static_cast<int>(codeSize()) && !cancelled(); ++n) {
        if (isFlagSet(cfProcStart, n)) {
            analyzeProc(0, pos2Adr(n));
        }
    }
}

}  // namespace analyze
}  // namespace idr
