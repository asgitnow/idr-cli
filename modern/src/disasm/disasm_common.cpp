#include <idr/disasm.h>

#include "disasm_legacy_line.h"

#include <cctype>
#include <cstdint>
#include <cstring>

#if defined(_MSC_VER)
#define idr_stricmp _stricmp
#else
#include <strings.h>
#define idr_stricmp strcasecmp
#endif

namespace idr {
namespace disasm {

namespace {

const char* Reg32Tab[8] = {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"};

}  // namespace

int MDisasm::Disassemble(std::uint32_t /*fromAdr*/, PDisInfo /*disInfo*/, char* /*disLine*/) {
    // Address-only overload requires external code buffer (legacy Adr2Pos + Code).
    return 0;
}

std::uint8_t MDisasm::GetOp(char* mnem) {
    const std::uint32_t dd = *reinterpret_cast<std::uint32_t*>(mnem);

    if ((dd & 0xFFFFFFu) == 'vom') {
        if (mnem[3] == 0 || mnem[4] == 'x') {
            return OP_MOV;
        }
        return OP_MOVS;
    }
    if (dd == 'hsup') {
        return OP_PUSH;
    }
    if (dd == 'pop') {
        return OP_POP;
    }
    if (dd == 'pmj') {
        return OP_JMP;
    }
    if (dd == 'rox') {
        return OP_XOR;
    }
    if (dd == 'pmc') {
        return OP_CMP;
    }
    if (dd == 'tset') {
        return OP_TEST;
    }
    if (dd == 'ael') {
        return OP_LEA;
    }
    if (dd == 'dda') {
        return OP_ADD;
    }
    if (dd == 'bus') {
        return OP_SUB;
    }
    if (dd == 'ro') {
        return OP_OR;
    }
    if (dd == 'dna') {
        return OP_AND;
    }
    if (dd == 'cni') {
        return OP_INC;
    }
    if (dd == 'ced') {
        return OP_DEC;
    }
    if (dd == 'lum') {
        return OP_MUL;
    }
    if (dd == 'vid') {
        return OP_DIV;
    }
    if (dd == 'lumi') {
        return OP_IMUL;
    }
    if (dd == 'vidi') {
        return OP_IDIV;
    }
    if (dd == 'lhs' || dd == 'dlhs') {
        return OP_SHL;
    }
    if (dd == 'rhs' || dd == 'drhs') {
        return OP_SHR;
    }
    if (dd == 'las') {
        return OP_SAL;
    }
    if (dd == 'ras') {
        return OP_SAR;
    }
    if (dd == 'gen') {
        return OP_NEG;
    }
    if (dd == 'ton') {
        return OP_NOT;
    }
    if (dd == 'cda') {
        return OP_ADC;
    }
    if (dd == 'bbs') {
        return OP_SBB;
    }
    if (dd == 'qdc') {
        return OP_CDQ;
    }
    if (dd == 'ghcx') {
        return OP_XCHG;
    }
    if (dd == 'tb') {
        return OP_BT;
    }
    if (dd == 'ctb') {
        return OP_BTC;
    }
    if (dd == 'rtb') {
        return OP_BTR;
    }
    if (dd == 'stb') {
        return OP_BTS;
    }

    if ((dd & 0xFFFFFFu) == 'tes') {
        return OP_SET;
    }

    return OP_UNK;
}

int MDisasm::GetOpType(char* op) {
    const char c = op[0];
    if (c == 0) {
        return otUND;
    }
    if (std::strchr(op, '[')) {
        return otMEM;
    }
    if (c >= '0' && c <= '9') {
        return otIMM;
    }
    if (c == 's' && op[1] == 't') {
        return otFST;
    }
    return otREG;
}

int MDisasm::GetRegister(char* reg) {
    for (int n = 0; n < 8; n++) {
        if (!idr_stricmp(Reg32Tab[n], reg)) {
            return n;
        }
    }
    return -1;
}

void normalizeLegacyDisLine(char* disLine) {
    if (!disLine || disLine[0] == '\0') {
        return;
    }

    char stripped[256]{};
    {
        const char* src = disLine;
        char* dst = stripped;
        while (*src && dst + 1 < stripped + sizeof(stripped)) {
            if (src[0] == '0' && (src[1] == 'x' || src[1] == 'X')) {
                src += 2;
                continue;
            }
            *dst++ = *src++;
        }
        *dst = '\0';
    }

    char* mnem_end = stripped;
    while (*mnem_end && *mnem_end != ' ') {
        ++mnem_end;
    }

    const int mnem_len = static_cast<int>(mnem_end - stripped);
    const char* rest = mnem_end;
    while (*rest == ' ') {
        ++rest;
    }

    char out[256]{};
    int o = 0;
    for (int i = 0; i < mnem_len && o < static_cast<int>(sizeof(out) - 1); ++i) {
        out[o++] = stripped[i];
    }
    if (*rest != '\0') {
        for (int i = mnem_len; i < kAsmMaxCopLen && o < static_cast<int>(sizeof(out) - 1); ++i) {
            out[o++] = ' ';
        }
    }

    while (*rest && o < static_cast<int>(sizeof(out) - 1)) {
        if (*rest == ',') {
            out[o++] = ',';
            ++rest;
            while (*rest == ' ') {
                ++rest;
            }
            while (*rest == '0' && rest[1] != '\0' && std::isxdigit(static_cast<unsigned char>(rest[1]))) {
                ++rest;
            }
            continue;
        }
        out[o++] = *rest++;
    }
    out[o] = '\0';
    std::strcpy(disLine, out);
}

}  // namespace disasm
}  // namespace idr
