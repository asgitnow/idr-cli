#include <idr/disasm.h>

#include "disasm_dis_layout.h"

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>

#if defined(_MSC_VER)
#include <windows.h>
#define idr_stricmp _stricmp
#else
#include <strings.h>
#define idr_stricmp strcasecmp
#ifdef _WIN32
#include <windows.h>
#endif
#endif

namespace idr {
namespace disasm {

#if defined(_WIN32) && defined(_M_IX86)
void disasm_detail_formatInstr(MDisasm* self, PDisInfo disInfo, char* disLine);
#endif

namespace {

const char* Reg8Tab[8] = {"al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"};
const char* Reg16Tab[8] = {"ax", "cx", "dx", "bx", "sp", "bp", "si", "di"};
const char* Reg32Tab[8] = {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"};
const char* SegRegTab[8] = {"es", "cs", "ss", "ds", "fs", "gs", "??", "??"};
const char* RegCombTab[8] = {"bx+si", "bx+di", "bp+si", "bp+di", "si", "di", "bp", "bx"};

#if defined(_WIN32) && defined(_M_IX86)
using DisDisassembleFn = int(__thiscall*)(void* self, std::uint32_t addrLow, std::uint32_t addrHigh,
                                          const std::uint8_t* from, int maxLen);

int disasmInvokeSafe(DisDisassembleFn fn, void* dis, std::uint32_t addrLow, std::uint32_t addrHigh,
                     const std::uint8_t* from, int maxLen) {
    int len = 0;
    __try {
        len = fn(dis, addrLow, addrHigh, from, maxLen);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        len = 0;
    }
    return len;
}

bool formatInstrInvokeSafe(MDisasm* self, PDisInfo disInfo, char* disLine) {
    __try {
        disasm_detail_formatInstr(self, disInfo, disLine);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}
#endif

std::uint32_t computeAddressWithDisp(void* dis, std::int32_t disp) {
    using namespace detail;

    std::uint32_t edi = disReadU32(dis, kOffInstrLen);
    const std::uint32_t ebx = disReadU32(dis, kOffField28);
    const std::uint32_t ebp = disReadU32(dis, kOffField2C);
    const bool operandSize = disReadU8(dis, kOffOperandSize) != 0;

    std::int64_t acc = static_cast<std::int32_t>(edi) + static_cast<std::int64_t>(disp);
    std::int32_t esi = static_cast<std::int32_t>(acc >> 32);
    edi = static_cast<std::uint32_t>(acc);

    acc = static_cast<std::int32_t>(edi) + static_cast<std::int64_t>(static_cast<std::int32_t>(ebx));
    esi += static_cast<std::int32_t>(acc >> 32);
    edi = static_cast<std::uint32_t>(acc);

    acc = static_cast<std::int32_t>(edi) + static_cast<std::int64_t>(static_cast<std::int32_t>(ebp));
    esi += static_cast<std::int32_t>(acc >> 32);
    edi = static_cast<std::uint32_t>(acc);

    if (!operandSize) {
        edi &= 0xFFFFu;
        esi = 0;
    }

    if (disReadU32(dis, kOffFlag08) == 0) {
        const std::uint32_t merged = (ebx & 0xFFFF0000u) | (edi & 0xFFFFu);
        edi = merged;
        esi = 0;
    }

    (void)esi;
    return edi;
}

}  // namespace

#if defined(_WIN32) && defined(_M_IX86)
void disasm_detail_formatInstr(MDisasm* self, PDisInfo disInfo, char* disLine) {
    self->FormatInstr(disInfo, disLine);
}
#endif

MDisasm::MDisasm() {
    hModule = nullptr;
    dis_ = nullptr;
#ifdef _WIN32
    pfnPdisNew_ = nullptr;
    pfnCchFormatInstr_ = nullptr;
    pfnDist_ = nullptr;
#endif
}

MDisasm::~MDisasm() {
#ifdef _WIN32
    if (hModule) {
        FreeLibrary(static_cast<HMODULE>(hModule));
    }
#endif
    hModule = nullptr;
    dis_ = nullptr;
}

int MDisasm::Init() {
#ifndef _WIN32
    return 0;
#else
    const char* dllPath = "dis.dll";
    if (const char* env = std::getenv("IDR_DIS_DLL")) {
        if (env[0] != '\0') {
            dllPath = env;
        }
    }

    hModule = LoadLibraryA(dllPath);
    if (!hModule) {
        return 0;
    }

    pfnPdisNew_ = reinterpret_cast<PdisNewFn>(
        GetProcAddress(static_cast<HMODULE>(hModule), "?PdisNew@DIS@@SGPAV1@W4DIST@1@@Z"));
    pfnCchFormatInstr_ = reinterpret_cast<CchFormatInstrFn>(
        GetProcAddress(static_cast<HMODULE>(hModule), "?CchFormatInstr@DIS@@QBEIPADI@Z"));
    pfnDist_ = reinterpret_cast<DistFn>(GetProcAddress(static_cast<HMODULE>(hModule), "?Dist@DIS@@QBE?AW4DIST@1@XZ"));

    if (!pfnPdisNew_ || !pfnCchFormatInstr_ || !pfnDist_) {
        FreeLibrary(static_cast<HMODULE>(hModule));
        hModule = nullptr;
        pfnPdisNew_ = nullptr;
        pfnCchFormatInstr_ = nullptr;
        pfnDist_ = nullptr;
        return 0;
    }

    dis_ = pfnPdisNew_(1);
    if (!dis_) {
        FreeLibrary(static_cast<HMODULE>(hModule));
        hModule = nullptr;
        return 0;
    }

    return 1;
#endif
}

int MDisasm::Disassemble(std::uint8_t* from, std::int64_t address, PDisInfo disInfo, char* disLine,
                         int maxBytes) {
#ifndef _WIN32
    (void)from;
    (void)address;
    (void)disInfo;
    (void)disLine;
    (void)maxBytes;
    return 0;
#else
    if (!dis_ || !from || maxBytes <= 0) {
        return 0;
    }

    if (maxBytes > 0x64) {
        maxBytes = 0x64;
    }

    std::lock_guard<std::mutex> lock(mutex_);

    int instrLen = 0;
#if defined(_M_IX86)
    const auto fn = reinterpret_cast<DisDisassembleFn>(detail::disVtableDisassemble(dis_));
    if (fn) {
        instrLen = disasmInvokeSafe(fn, dis_, static_cast<std::uint32_t>(address),
                                    static_cast<std::uint32_t>(address >> 32), from, maxBytes);
    }
#else
    (void)from;
    (void)address;
    return 0;
#endif

    if (instrLen <= 0 || instrLen > maxBytes || instrLen > 15) {
        return 0;
    }

    if (disInfo) {
        std::memset(disInfo, 0, sizeof(DisInfo));
        disInfo->OpRegIdx[0] = -1;
        disInfo->OpRegIdx[1] = -1;
        disInfo->OpRegIdx[2] = -1;
        disInfo->BaseReg = -1;
        disInfo->IndxReg = -1;
        disInfo->RepPrefix = -1;
        disInfo->SegPrefix = -1;

#if defined(_M_IX86)
        if (!formatInstrInvokeSafe(this, disInfo, disLine)) {
            return 0;
        }
#else
        FormatInstr(disInfo, disLine);
#endif
        if (disInfo->IndxReg != -1 && !disInfo->Scale) {
            disInfo->Scale = 1;
        }

        const std::uint32_t dd = *reinterpret_cast<std::uint32_t*>(disInfo->Mnem);
        if (disInfo->Mnem[0] == 'f' || dd == 'tiaw') {
            disInfo->Float = true;
        } else if (disInfo->Mnem[0] == 'j') {
            disInfo->Branch = true;
            if (disInfo->Mnem[1] != 'm') {
                disInfo->Conditional = true;
            }
        } else if (dd == 'llac') {
            disInfo->Call = true;
        } else if (dd == 'ter') {
            disInfo->Ret = true;
        }
    }

    return instrLen;
#endif
}

bool MDisasm::GetAddressSize() {
    return detail::disReadU8(dis_, detail::kOffAddrSize) != 0;
}

bool MDisasm::GetOperandSize() {
    return detail::disReadU8(dis_, detail::kOffOperandSize) != 0;
}

std::uint8_t MDisasm::GetSegPrefix() {
    return detail::disReadU8(dis_, detail::kOffSegPrefix);
}

std::uint8_t MDisasm::GetRepPrefix() {
    return detail::disReadU8(dis_, detail::kOffRepPrefix);
}

std::uint8_t MDisasm::GetCop() {
    return detail::disReadViaRel(dis_, detail::kOffCopRel, detail::kOffInstrBytes);
}

std::uint8_t MDisasm::GetCop1() {
    return detail::disReadViaRel(dis_, detail::kOffCopRel, detail::kOffInstrBytes + 1);
}

std::uint8_t MDisasm::GetPostByte() {
    return detail::disReadViaRel(dis_, detail::kOffPostByteRel, detail::kOffInstrBytes);
}

void MDisasm::SetPostByte(std::uint8_t b) {
    detail::disWriteU8ViaRel(dis_, detail::kOffPostByteRel, detail::kOffInstrBytes, b);
}

std::uint8_t MDisasm::GetPostByteMod() {
    return static_cast<std::uint8_t>(GetPostByte() & 0xC0);
}

int MDisasm::GetPostByteReg() {
    return (GetPostByte() >> 3) & 7;
}

int MDisasm::GetPostByteRm() {
    return GetPostByte() & 7;
}

void MDisasm::SetOffset(std::uint32_t ofs) {
    if (GetAddressSize()) {
        detail::disWriteU32ViaRel(dis_, detail::kOffDataRel, detail::kOffInstrBytes, ofs);
    } else {
        detail::disWriteU16ViaRel(dis_, detail::kOffDataRel, detail::kOffInstrBytes, static_cast<std::uint16_t>(ofs));
    }
}

void MDisasm::GetInstrBytes(std::uint8_t* dst) {
    const auto len = detail::disReadU32(dis_, detail::kOffInstrLen);
    std::memcpy(dst, detail::disBase(dis_) + detail::kOffInstrBytes, len);
}

const char* MDisasm::GetSizeString(int size) {
    if (size == 1) {
        return "byte";
    }
    if (size == 2) {
        return "word";
    }
    if (size == 4) {
        return "dword";
    }
    if (size == 6) {
        return "fword";
    }
    if (size == 8) {
        return "qword";
    }
    if (size == 10) {
        return "tbyte";
    }
    return nullptr;
}

void MDisasm::FormatInstr(PDisInfo disInfo, char* disLine) {
    using namespace detail;

    const std::uint8_t repPrefix = GetRepPrefix();
    int bytes = 0;
    char* opName = disOpNamePtr(dis_);
    char* argInfo = disArgInfoPtr(dis_);
    if (!opName || !argInfo) {
        return;
    }

    if (disLine) {
        *disLine = 0;
    }

    if (repPrefix) {
        switch (repPrefix) {
        case 0xF0:
            if (disLine) {
                std::strcat(disLine, "lock ");
            }
            disInfo->RepPrefix = 0;
            bytes = 5;
            break;
        case 0xF2:
            if (disLine) {
                std::strcat(disLine, "repne ");
            }
            disInfo->RepPrefix = 1;
            bytes = 6;
            break;
        case 0xF3:
            if ((GetCop() & 0xF6) == 0xA6) {
                if (disLine) {
                    std::strcat(disLine, "repe ");
                }
                disInfo->RepPrefix = 2;
                bytes = 5;
            } else {
                if (disLine) {
                    std::strcat(disLine, "rep ");
                }
                disInfo->RepPrefix = 3;
                bytes = 4;
            }
            break;
        default:
            break;
        }
    }

    if (!GetOperandSize()) {
        switch (GetCop()) {
        case 0x60:
            opName = const_cast<char*>("pusha");
            break;
        case 0x61:
            opName = const_cast<char*>("popa");
            break;
        case 0x98:
            opName = const_cast<char*>("cbw");
            break;
        case 0x99:
            opName = const_cast<char*>("cwd");
            break;
        case 0x9C:
            opName = const_cast<char*>("pushf");
            break;
        case 0x9D:
            opName = const_cast<char*>("popf");
            break;
        case 0xCF:
            opName = const_cast<char*>("iret");
            break;
        default:
            break;
        }
    }

    if (!GetAddressSize() && GetCop() == 0xE3) {
        opName = const_cast<char*>("jcxz");
    }

    if (disLine) {
        std::strcat(disLine, opName);
    }
    std::strncpy(disInfo->Mnem, opName, sizeof(disInfo->Mnem) - 1);
    disInfo->Mnem[sizeof(disInfo->Mnem) - 1] = '\0';
    bytes += static_cast<int>(std::strlen(opName));

    for (int i = 0; i < 3; i++) {
        if (!*argInfo) {
            break;
        }
        if (disLine) {
            if (!i) {
                for (; bytes < kAsmMaxCopLen; bytes++) {
                    std::strcat(disLine, " ");
                }
            } else {
                std::strcat(disLine, ",");
            }
        }

        const std::uint32_t cmd = static_cast<std::uint8_t>(argInfo[0]);
        std::uint32_t arg = 0;
        std::memcpy(reinterpret_cast<char*>(&arg) + 1, argInfo + 1, sizeof(std::uint16_t));
        argInfo += 4;

        FormatArg(i, cmd, arg, disInfo, disLine);
        disInfo->OpNum++;
    }
}

int MDisasm::OutputGeneralRegister(char* dst, int reg, int size) {
    if (size == 1) {
        std::strcat(dst, Reg8Tab[reg]);
        return 0;
    }

    if (size == 2) {
        std::strcat(dst, Reg16Tab[reg]);
        return 8;
    }

    const std::uint8_t operandSize = GetOperandSize();
    if (size != 4 && !operandSize) {
        std::strcat(dst, Reg16Tab[reg]);
        return 8;
    }

    std::strcat(dst, Reg32Tab[reg]);
    return 16;
}

void MDisasm::OutputHex(char* dst, std::uint32_t val) {
    char buf[12];

    if (val <= 9) {
        std::sprintf(dst + std::strlen(dst), "%ld", static_cast<long>(val));
        return;
    }
    std::sprintf(buf, "%lX", static_cast<unsigned long>(val));
    const std::uint8_t b = static_cast<std::uint8_t>(buf[0]);
    if (!std::isdigit(b)) {
        std::strcat(dst, "0");
    }
    std::strcat(dst, buf);
}

std::uint32_t MDisasm::GetAddress() {
    using namespace detail;

    const int n = static_cast<int>(disReadU32(dis_, kOffAddrKind));

    switch (n) {
    case 0:
    case 1:
    case 2:
    case 3:
    case 7:
    case 8:
    case 9:
    case 0x11:
        return 0;
    case 4:
    case 0xA:
    case 0xC:
    case 0xD: {
        const std::int8_t byteDisp =
            static_cast<std::int8_t>(disReadViaRel(dis_, kOffDataRel, kOffInstrBytes));
        return computeAddressWithDisp(dis_, byteDisp);
    }
    case 5:
    case 0xB:
    case 0xE:
    case 0xF: {
        std::int32_t disp = 0;
        if (disReadU8(dis_, kOffOperandSize) != 0) {
            disp = static_cast<std::int32_t>(disReadU32ViaRel(dis_, kOffDataRel, kOffInstrBytes));
        } else {
            disp = static_cast<std::int16_t>(disReadU16ViaRel(dis_, kOffDataRel, kOffInstrBytes));
        }
        return computeAddressWithDisp(dis_, disp);
    }
    case 6:
    case 0x10:
        return disReadU32ViaRel(dis_, kOffDataRel, kOffInstrBytes);
    default:
        return 0;
    }
}

void MDisasm::OutputSegPrefix(char* dst, PDisInfo disInfo) {
    const std::uint8_t segPrefix = GetSegPrefix();
    const char* sptr = nullptr;

    switch (segPrefix) {
    case 0x26:
        sptr = "es:";
        disInfo->SegPrefix = 0;
        break;
    case 0x2E:
        sptr = "cs:";
        disInfo->SegPrefix = 1;
        break;
    case 0x36:
        sptr = "ss:";
        disInfo->SegPrefix = 2;
        break;
    case 0x3E:
        sptr = "ds:";
        disInfo->SegPrefix = 3;
        break;
    case 0x64:
        sptr = "fs:";
        disInfo->SegPrefix = 4;
        break;
    case 0x65:
        sptr = "gs:";
        disInfo->SegPrefix = 5;
        break;
    default:
        break;
    }

    if (sptr) {
        std::strcat(dst, sptr);
    }
}

int MDisasm::EvaluateOperandSize() {
    using namespace detail;

    const std::uint8_t operandSize = GetOperandSize();
    const std::uint32_t ofs = disFmtSecondFieldPtr(dis_);

    const int opSize = operandSize ? 4 : 2;
    if (ofs == 0x1041BB30u || ofs == 0x1041C370u) {
        return 0;
    }
    if (ofs == 0x1041BC38u) {
        return 2 * opSize;
    }
    if (ofs == 0x1041BCB0u || ofs == 0x1041C3E8u) {
        return opSize + 2;
    }
    if (ofs == 0x1041BC98u || ofs == 0x1041C460u) {
        return operandSize ? 28 : 14;
    }
    if (ofs == 0x1041BCF8u || ofs == 0x1041C4C0u) {
        return operandSize ? 108 : 94;
    }
    return opSize;
}

void MDisasm::OutputSizePtr(int size, bool mm, PDisInfo disInfo, char* disLine) {
    const char* sptr = nullptr;

    if (!size) {
        size = EvaluateOperandSize();
    }
    switch (size) {
    case 1:
        sptr = "byte";
        break;
    case 2:
        sptr = "word";
        break;
    case 4:
        sptr = "dword";
        break;
    case 6:
        sptr = "fword";
        break;
    case 8:
        sptr = mm ? "mmword" : "qword";
        break;
    case 10:
        sptr = "tbyte";
        break;
    case 16:
        if (mm) {
            sptr = "xmmword";
        }
        break;
    default:
        break;
    }
    if (sptr) {
        if (disLine) {
            std::strcat(disLine, sptr);
            std::strcat(disLine, " ptr ");
        }
        disInfo->OpSize = static_cast<std::uint8_t>(size);
        std::strcpy(disInfo->sSize, sptr);
    }
}

void MDisasm::OutputMemAdr32(int argno, char* dst, std::uint32_t arg, bool f1, bool f2, PDisInfo disInfo, char* disLine) {
    using namespace detail;

    const std::uint8_t postByte = disReadViaRel(dis_, kOffPostByteRel, kOffInstrBytes);
    const std::uint8_t mod = static_cast<std::uint8_t>(postByte & 0xC0);

    if (mod == 0xC0) {
        if (!f1 && !f2) {
            const int idxval = postByte & 7;
            const int idxofs = OutputGeneralRegister(dst, idxval, arg);
            disInfo->OpRegIdx[argno] = idxofs + idxval;
            return;
        }
        if (f2) {
            std::strcat(dst, "x");
        }
        std::sprintf(dst + std::strlen(dst), "mm%d", postByte & 7);
        return;
    }

    bool ofs = false;
    int index = -1;
    int ss = 1;

    const auto rel = disReadRel32(dis_, kOffPostByteRel);
    const std::uint8_t* pos = reinterpret_cast<const std::uint8_t*>(disBase(dis_) + rel + kOffInstrBytes + 1);

    int base = postByte & 7;

    if (base != 4) {
        if ((postByte & 0xC7) == 5) {
            ofs = true;
            base = -1;
        }
    } else {
        const std::uint8_t sib = *pos++;
        if ((sib & 7) == 5 && !mod) {
            base = -1;
        } else {
            base = sib & 7;
        }
        index = (sib >> 3) & 7;
        if (index != 4) {
            ss = 1 << (sib >> 6);
        } else {
            index = -1;
        }
        if ((sib & 7) == 5 && !mod) {
            ofs = true;
        }
    }

    std::uint32_t offset32 = 0;
    if ((postByte & 0xC0) == 0x40) {
        const std::uint8_t b = *pos;
        offset32 = b;
        if ((b & 0x80) != 0) {
            offset32 |= 0xFFFFFF00u;
        }
    } else if ((postByte & 0xC0) == 0x80) {
        ofs = true;
    }

    if (ofs) {
        std::memcpy(&offset32, pos, sizeof(offset32));
    }

    const bool mm = (f1 || f2);
    OutputSizePtr(static_cast<int>(arg), mm, disInfo, disLine);
    OutputSegPrefix(dst, disInfo);
    const bool ib = (base != -1 || index != -1);

    if (!GetSegPrefix() && !ib) {
        disInfo->SegPrefix = 3;
        std::strcat(dst, "ds:");
    }
    std::strcat(dst, "[");
    bool ofs1 = (offset32 != 0);

    if (ib) {
        if (base != -1) {
            std::strcat(dst, Reg32Tab[base]);
            disInfo->BaseReg = base + 16;
        }
        if (index != -1) {
            if (base != -1) {
                std::strcat(dst, "+");
            }
            std::strcat(dst, Reg32Tab[index]);
            disInfo->IndxReg = index + 16;
            if (ss != 1) {
                std::sprintf(dst + std::strlen(dst), "*%d", ss);
                disInfo->Scale = ss;
            }
        }
    } else {
        ofs1 = true;
    }

    if (ofs) {
        disInfo->Offset = offset32;
        if (ib) {
            if (static_cast<std::int32_t>(offset32) < 0) {
                std::strcat(dst, "-");
                offset32 = static_cast<std::uint32_t>(-static_cast<std::int32_t>(offset32));
            } else {
                std::strcat(dst, "+");
            }
        }
        OutputHex(dst, offset32);
        std::strcat(dst, "]");
        return;
    }

    if (ofs1) {
        disInfo->Offset = offset32;
        if (ib) {
            if (static_cast<std::int32_t>(offset32) < 0) {
                std::strcat(dst, "-");
                offset32 = static_cast<std::uint32_t>(-static_cast<std::int32_t>(offset32));
            } else {
                std::strcat(dst, "+");
            }
        }
        OutputHex(dst, offset32);
    }
    std::strcat(dst, "]");
}

void MDisasm::OutputMemAdr16(int argno, char* dst, std::uint32_t arg, bool f1, bool f2, PDisInfo disInfo, char* disLine) {
    using namespace detail;

    const std::uint8_t postByte = disReadViaRel(dis_, kOffPostByteRel, kOffInstrBytes);

    if ((postByte & 0xC0) == 0xC0) {
        if (!f1 && !f2) {
            const int idxval = postByte & 7;
            const int idxofs = OutputGeneralRegister(dst, idxval, arg);
            disInfo->OpRegIdx[argno] = idxofs + idxval;
            return;
        }
        if (f2) {
            std::strcat(dst, "x");
        }
        std::sprintf(dst + std::strlen(dst), "mm%d", postByte & 7);
        return;
    }

    bool ofs = false;
    const char* regcomb = nullptr;
    char sign = 0;
    std::uint32_t offset16 = 0;

    if ((postByte & 0xC7) == 6) {
        ofs = true;
    } else {
        const std::uint8_t b = postByte & 7;
        regcomb = RegCombTab[b];
        if (b == 0 || b == 1 || b == 7) {
            disInfo->BaseReg = 11;
        }
        if (b == 2 || b == 3 || b == 6) {
            disInfo->BaseReg = 13;
        }
        if (b == 0 || b == 2 || b == 4) {
            disInfo->IndxReg = 14;
        }
        if (b == 1 || b == 3 || b == 5) {
            disInfo->IndxReg = 15;
        }
    }

    if ((postByte & 0xC0) == 0x40) {
        const std::uint8_t b = disReadViaRel(dis_, kOffPostByteRel, kOffInstrBytes + 1);
        if ((b & 0x80) != 0) {
            sign = '-';
            offset16 = static_cast<std::uint32_t>(-static_cast<std::int8_t>(b)) & 0xFFu;
        } else {
            sign = '+';
            offset16 = b;
        }
    } else if ((postByte & 0xC0) == 0x80) {
        ofs = true;
    }

    const bool mm = (f1 || f2);
    OutputSizePtr(static_cast<int>(arg), mm, disInfo, disLine);
    OutputSegPrefix(dst, disInfo);

    if (!GetSegPrefix() && !regcomb) {
        std::strcat(dst, "ds:");
        disInfo->SegPrefix = 3;
    }
    std::strcat(dst, "[");
    if (regcomb) {
        std::strcat(dst, regcomb);
    }

    if (ofs) {
        if (regcomb) {
            std::strcat(dst, "+");
        }
        const std::uint32_t dval = disReadU16ViaRel(dis_, kOffPostByteRel, kOffInstrBytes + 1);
        disInfo->Offset = dval;
        std::sprintf(dst + std::strlen(dst), "%04lX]", static_cast<unsigned long>(dval));
        return;
    }
    if (sign) {
        disInfo->Offset = offset16;
        std::sprintf(dst + std::strlen(dst), "%c", sign);
        OutputHex(dst, offset16);
        std::strcat(dst, "]");
    }
}

void MDisasm::FormatArg(int argno, std::uint32_t cmd, std::uint32_t arg, PDisInfo disInfo, char* disLine) {
    using namespace detail;

    std::uint8_t addressSize = 0;
    std::uint8_t operandSize = 0;
    std::uint32_t dval = 0;
    std::uint32_t adr = 0;
    int idxofs = 0;
    int idxval = 0;
    int stno = 0;
    char op[64];
    char* p = op;

    *p = 0;

    switch (cmd) {
    case 1:
        operandSize = GetOperandSize();
        if (operandSize) {
            dval = disReadU16ViaRel(dis_, kOffDataRel, 0x40);
            p += std::sprintf(p, "%04lX:", static_cast<unsigned long>(dval));
            dval = disReadU32ViaRel(dis_, kOffDataRel, kOffInstrBytes);
            std::sprintf(p, "%08lX", static_cast<unsigned long>(dval));
        } else {
            dval = disReadU16ViaRel(dis_, kOffDataRel, 0x3E);
            p += std::sprintf(p, "%04lX:", static_cast<unsigned long>(dval));
            dval = disReadU16ViaRel(dis_, kOffDataRel, kOffInstrBytes);
            std::sprintf(p, "%04lX", static_cast<unsigned long>(dval));
        }
        break;
    case 2:
        std::sprintf(op, "cr%d", GetPostByteReg());
        break;
    case 3:
        std::sprintf(op, "%u", arg);
        disInfo->Immediate = arg;
        break;
    case 4:
        std::sprintf(op, "dr%d", GetPostByteReg());
        break;
    case 5:
        idxval = GetCop() & 7;
        idxofs = OutputGeneralRegister(op, idxval, arg);
        disInfo->OpRegIdx[argno] = idxofs + idxval;
        break;
    case 6:
        idxval = GetCop1() & 7;
        idxofs = OutputGeneralRegister(op, idxval, arg);
        disInfo->OpRegIdx[argno] = idxofs + idxval;
        break;
    case 7:
        if (GetCop() == 0x83) {
            dval = static_cast<std::uint32_t>(
                static_cast<std::int32_t>(static_cast<std::int8_t>(disReadViaRel(dis_, kOffDataRel, kOffInstrBytes))));
        } else {
            dval = disReadViaRel(dis_, kOffDataRel, kOffInstrBytes);
        }
        disInfo->Immediate = dval;
        OutputHex(op, dval);
        break;
    case 8:
        dval = disReadViaRel(dis_, kOffDataRel, 0x3E);
        disInfo->Immediate = dval;
        OutputHex(op, dval);
        break;
    case 9:
        operandSize = GetOperandSize();
        if (operandSize) {
            dval = disReadU32ViaRel(dis_, kOffDataRel, kOffInstrBytes);
        } else {
            dval = disReadU16ViaRel(dis_, kOffDataRel, kOffInstrBytes);
        }
        disInfo->Immediate = dval;
        OutputHex(op, dval);
        break;
    case 0xA:
        dval = disReadU16ViaRel(dis_, kOffDataRel, kOffInstrBytes);
        disInfo->Immediate = dval;
        OutputHex(op, dval);
        break;
    case 0xB:
    case 0xC:
        adr = GetAddress();
        disInfo->Immediate = adr;
        std::sprintf(op, "%08lX", static_cast<unsigned long>(adr));
        break;
    case 0xD:
    case 0xF:
    case 0x1B:
        addressSize = GetAddressSize();
        if (addressSize) {
            OutputMemAdr32(argno, op, arg, (cmd == 0xD), (cmd == 0x1B), disInfo, disLine);
        } else {
            OutputMemAdr16(argno, op, arg, (cmd == 0xD), (cmd == 0x1B), disInfo, disLine);
        }
        break;
    case 0xE:
        std::sprintf(op, "mm%d", GetPostByteReg());
        break;
    case 0x10:
        idxval = GetPostByteReg();
        idxofs = OutputGeneralRegister(op, idxval, arg);
        disInfo->OpRegIdx[argno] = idxofs + idxval;
        break;
    case 0x11:
        idxval = GetPostByteReg();
        disInfo->OpRegIdx[argno] = idxval + 24;
        std::sprintf(op, "%s", SegRegTab[idxval]);
        break;
    case 0x12:
        OutputSegPrefix(op, disInfo);
        addressSize = GetAddressSize();
        if (addressSize) {
            dval = disReadU32ViaRel(dis_, kOffDataRel, kOffInstrBytes);
        } else {
            dval = disReadU16ViaRel(dis_, kOffDataRel, kOffInstrBytes);
        }
        std::sprintf(op + std::strlen(op), "[%08lX]", static_cast<unsigned long>(dval));
        disInfo->Offset = dval;
        break;
    case 0x13:
        std::strcpy(op, Reg8Tab[arg]);
        disInfo->OpRegIdx[argno] = static_cast<int>(arg);
        break;
    case 0x14:
        idxval = static_cast<int>(arg);
        idxofs = OutputGeneralRegister(op, idxval, 0);
        disInfo->OpRegIdx[argno] = idxofs + idxval;
        break;
    case 0x15:
        std::strcpy(op, Reg8Tab[arg]);
        disInfo->OpRegIdx[argno] = static_cast<int>(arg);
        break;
    case 0x16:
        std::strcpy(op, "st");
        disInfo->OpRegIdx[argno] = 30;
        break;
    case 0x17:
        stno = GetPostByteRm();
        std::sprintf(op, "st(%d)", stno);
        disInfo->OpRegIdx[argno] = stno + 30;
        break;
    case 0x18:
        std::strcpy(op, SegRegTab[arg]);
        disInfo->OpRegIdx[argno] = static_cast<int>(arg) + 24;
        break;
    case 0x19:
        std::sprintf(op, "tr%d", GetPostByteReg());
        break;
    case 0x1A:
        OutputSizePtr(arg, false, disInfo, disLine);
        OutputSegPrefix(op, disInfo);
        addressSize = GetAddressSize();
        if (addressSize) {
            disInfo->BaseReg = 22;
            std::sprintf(op + std::strlen(op), "[%s]", "esi");
        } else {
            disInfo->BaseReg = 14;
            std::strcat(op, "[si]");
        }
        break;
    case 0x1C:
        std::sprintf(op, "xmm%d", GetPostByteReg());
        break;
    case 0x1D:
        OutputSizePtr(arg, false, disInfo, disLine);
        addressSize = GetAddressSize();
        if (addressSize) {
            disInfo->BaseReg = 23;
            std::sprintf(op, "[%s]", "edi");
        } else {
            disInfo->SegPrefix = 0;
            disInfo->BaseReg = 15;
            std::strcpy(op, "es:[di]");
        }
        break;
    case 0x1E:
        OutputSizePtr(1, false, disInfo, disLine);
        OutputSegPrefix(op, disInfo);
        addressSize = GetAddressSize();
        if (addressSize) {
            disInfo->BaseReg = 19;
            std::sprintf(op + std::strlen(op), "[%s]", "ebx");
        } else {
            disInfo->BaseReg = 11;
            std::strcat(op, "[bx]");
        }
        break;
    default:
        break;
    }

    if (argno == 0) {
        std::strncpy(disInfo->Op1, op, sizeof(disInfo->Op1) - 1);
        disInfo->Op1[sizeof(disInfo->Op1) - 1] = '\0';
        disInfo->OpType[0] = static_cast<std::uint8_t>(GetOpType(op));
    } else if (argno == 1) {
        disInfo->OpType[1] = static_cast<std::uint8_t>(GetOpType(op));
    } else {
        disInfo->OpType[2] = static_cast<std::uint8_t>(GetOpType(op));
    }

    if (disLine) {
        std::strcat(disLine, op);
    }
}

}  // namespace disasm
}  // namespace idr
