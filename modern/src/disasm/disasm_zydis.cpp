#include <idr/disasm.h>

#include "disasm_legacy_line.h"

#include <Zydis/Utils.h>
#include <Zydis/Zydis.h>

#include <cstring>
#include <mutex>

namespace idr {
namespace disasm {

namespace {

struct ZydisState {
    ZydisDecoder decoder{};
    ZydisFormatter formatter{};
    bool ready{false};
};

int regIndexFromZydis(ZydisRegister reg) {
    switch (reg) {
        case ZYDIS_REGISTER_EAX:
        case ZYDIS_REGISTER_AX:
        case ZYDIS_REGISTER_AL:
        case ZYDIS_REGISTER_AH:
            return 0;
        case ZYDIS_REGISTER_ECX:
        case ZYDIS_REGISTER_CX:
        case ZYDIS_REGISTER_CL:
        case ZYDIS_REGISTER_CH:
            return 1;
        case ZYDIS_REGISTER_EDX:
        case ZYDIS_REGISTER_DX:
        case ZYDIS_REGISTER_DL:
        case ZYDIS_REGISTER_DH:
            return 2;
        case ZYDIS_REGISTER_EBX:
        case ZYDIS_REGISTER_BX:
        case ZYDIS_REGISTER_BL:
        case ZYDIS_REGISTER_BH:
            return 3;
        case ZYDIS_REGISTER_ESP:
        case ZYDIS_REGISTER_SP:
            return 4;
        case ZYDIS_REGISTER_EBP:
        case ZYDIS_REGISTER_BP:
            return 5;
        case ZYDIS_REGISTER_ESI:
        case ZYDIS_REGISTER_SI:
            return 6;
        case ZYDIS_REGISTER_EDI:
        case ZYDIS_REGISTER_DI:
            return 7;
        default:
            return -1;
    }
}

int regEncodingBase(const ZydisDecodedOperand& op) {
    if (op.size <= 8) {
        return 0;
    }
    if (op.size <= 16) {
        return 8;
    }
    return 16;
}

int encodeRegIdx(int rawIdx, int base) {
    if (rawIdx < 0) {
        return -1;
    }
    return base + rawIdx;
}

void resetDisInfo(PDisInfo disInfo) {
    std::memset(disInfo, 0, sizeof(DisInfo));
    disInfo->OpRegIdx[0] = -1;
    disInfo->OpRegIdx[1] = -1;
    disInfo->OpRegIdx[2] = -1;
    disInfo->BaseReg = -1;
    disInfo->IndxReg = -1;
    disInfo->RepPrefix = -1;
    disInfo->SegPrefix = -1;
}

std::uint32_t immToU32(const ZydisDecodedOperand& op) {
    if (op.imm.is_signed) {
        return static_cast<std::uint32_t>(static_cast<std::int64_t>(op.imm.value.s));
    }
    return static_cast<std::uint32_t>(op.imm.value.u);
}

void fillOperand(PDisInfo disInfo, int opIdx, const ZydisDecodedOperand& op) {
    if (opIdx < 0 || opIdx >= 3) {
        return;
    }

    const int regBase = regEncodingBase(op);

    switch (op.type) {
        case ZYDIS_OPERAND_TYPE_REGISTER:
            disInfo->OpType[opIdx] = otREG;
            disInfo->OpRegIdx[opIdx] = encodeRegIdx(regIndexFromZydis(op.reg.value), regBase);
            break;
        case ZYDIS_OPERAND_TYPE_IMMEDIATE:
            disInfo->OpType[opIdx] = otIMM;
            disInfo->Immediate = immToU32(op);
            break;
        case ZYDIS_OPERAND_TYPE_MEMORY:
            disInfo->OpType[opIdx] = otMEM;
            if (op.mem.base != ZYDIS_REGISTER_NONE) {
                disInfo->BaseReg = encodeRegIdx(regIndexFromZydis(op.mem.base), regBase);
            }
            if (op.mem.index != ZYDIS_REGISTER_NONE) {
                disInfo->IndxReg = encodeRegIdx(regIndexFromZydis(op.mem.index), regBase);
            }
            disInfo->Scale = op.mem.scale ? op.mem.scale : 1;
            if (op.mem.disp.has_displacement) {
                disInfo->Offset = static_cast<std::uint32_t>(op.mem.disp.value);
            }
            break;
        default:
            disInfo->OpType[opIdx] = otUND;
            break;
    }
}

void resolveBranchTarget(PDisInfo disInfo, const ZydisDecodedInstruction& instruction,
                         const ZydisDecodedOperand* operands, ZyanU64 runtime_address) {
    if (!disInfo->Branch && !disInfo->Call) {
        return;
    }

    for (ZyanU8 i = 0; i < instruction.operand_count; ++i) {
        const ZydisDecodedOperand& op = operands[i];
        if (op.type != ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            continue;
        }

        ZyanU64 target = 0;
        if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&instruction, &op, runtime_address, &target))) {
            disInfo->Immediate = static_cast<std::uint32_t>(target);
            return;
        }

        if (op.imm.is_relative) {
            disInfo->Immediate = static_cast<std::uint32_t>(
                runtime_address + instruction.length + static_cast<ZyanI64>(op.imm.value.s));
        } else {
            disInfo->Immediate = immToU32(op);
        }
        return;
    }
}

void setControlFlags(PDisInfo disInfo) {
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

void extractFirstOperand(PDisInfo disInfo, const char* disLine) {
    if (!disInfo || !disLine) {
        return;
    }

    const char* p = disLine + kAsmMaxCopLen;
    while (*p == ' ') {
        ++p;
    }
    if (*p == '\0') {
        return;
    }

    const char* end = std::strchr(p, ',');
    const std::size_t len = end ? static_cast<std::size_t>(end - p) : std::strlen(p);
    const std::size_t copy = len < sizeof(disInfo->Op1) - 1 ? len : sizeof(disInfo->Op1) - 1;
    std::memcpy(disInfo->Op1, p, copy);
    disInfo->Op1[copy] = '\0';
}

}  // namespace

MDisasm::MDisasm() {
    hModule = nullptr;
    dis_ = new ZydisState();
}

MDisasm::~MDisasm() {
    delete static_cast<ZydisState*>(dis_);
    dis_ = nullptr;
}

int MDisasm::Init() {
    auto* st = static_cast<ZydisState*>(dis_);
    if (ZYAN_FAILED(ZydisDecoderInit(&st->decoder, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32))) {
        return 0;
    }
    if (ZYAN_FAILED(ZydisFormatterInit(&st->formatter, ZYDIS_FORMATTER_STYLE_INTEL))) {
        return 0;
    }
    st->ready = true;
    return 1;
}

int MDisasm::Disassemble(std::uint8_t* from, std::int64_t address, PDisInfo disInfo, char* disLine,
                         int maxBytes) {
    if (!from || maxBytes <= 0 || !dis_) {
        return 0;
    }
    if (maxBytes > 0x64) {
        maxBytes = 0x64;
    }

    auto* st = static_cast<ZydisState*>(dis_);
    if (!st->ready) {
        return 0;
    }

    std::lock_guard<std::mutex> lock(mutex_);

    ZydisDecodedInstruction instruction{};
    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};

    const ZyanStatus status = ZydisDecoderDecodeFull(
        &st->decoder, from, static_cast<ZyanUSize>(maxBytes), &instruction, operands);
    if (!ZYAN_SUCCESS(status)) {
        return 0;
    }

    const int instrLen = static_cast<int>(instruction.length);
    if (instrLen <= 0 || instrLen > maxBytes || instrLen > 15) {
        return 0;
    }

    const ZyanU64 runtime_address = static_cast<ZyanU64>(address);

    if (disInfo) {
        resetDisInfo(disInfo);

        const char* mnem = ZydisMnemonicGetString(instruction.mnemonic);
        if (mnem) {
            std::strncpy(disInfo->Mnem, mnem, sizeof(disInfo->Mnem) - 1);
            disInfo->Mnem[sizeof(disInfo->Mnem) - 1] = '\0';
        }

        disInfo->OpNum = instruction.operand_count_visible;
        for (ZyanU8 i = 0; i < instruction.operand_count_visible; ++i) {
            fillOperand(disInfo, static_cast<int>(i), operands[i]);
        }

        setControlFlags(disInfo);
        resolveBranchTarget(disInfo, instruction, operands, runtime_address);

        if (disInfo->IndxReg != -1 && !disInfo->Scale) {
            disInfo->Scale = 1;
        }

        disInfo->OpSize = static_cast<std::uint8_t>(instruction.length);
    }

    if (disLine) {
        ZydisFormatterFormatInstruction(
            &st->formatter, &instruction, operands, instruction.operand_count_visible, disLine, 256,
            runtime_address, ZYAN_NULL);
        normalizeLegacyDisLine(disLine);
        if (disInfo) {
            extractFirstOperand(disInfo, disLine);
        }
    }

    return instrLen;
}

bool MDisasm::GetAddressSize() {
    return false;
}

bool MDisasm::GetOperandSize() {
    return true;
}

std::uint8_t MDisasm::GetSegPrefix() {
    return 0;
}

std::uint8_t MDisasm::GetRepPrefix() {
    return 0;
}

std::uint8_t MDisasm::GetCop() {
    return 0;
}

std::uint8_t MDisasm::GetCop1() {
    return 0;
}

std::uint8_t MDisasm::GetPostByte() {
    return 0;
}

void MDisasm::SetPostByte(std::uint8_t /*b*/) {}

std::uint8_t MDisasm::GetPostByteMod() {
    return 0;
}

int MDisasm::GetPostByteReg() {
    return 0;
}

int MDisasm::GetPostByteRm() {
    return 0;
}

void MDisasm::SetOffset(std::uint32_t /*ofs*/) {}

void MDisasm::GetInstrBytes(std::uint8_t* /*dst*/) {}

const char* MDisasm::GetSizeString(int /*size*/) {
    return "";
}

void MDisasm::FormatInstr(PDisInfo /*disInfo*/, char* /*disLine*/) {}

int MDisasm::OutputGeneralRegister(char* /*dst*/, int /*reg*/, int /*size*/) {
    return 0;
}

void MDisasm::OutputHex(char* /*dst*/, std::uint32_t /*val*/) {}

std::uint32_t MDisasm::GetAddress() {
    return 0;
}

void MDisasm::OutputSegPrefix(char* /*dst*/, PDisInfo /*disInfo*/) {}

int MDisasm::EvaluateOperandSize() {
    return 4;
}

void MDisasm::OutputSizePtr(int /*size*/, bool /*mm*/, PDisInfo /*disInfo*/, char* /*disLine*/) {}

void MDisasm::OutputMemAdr32(int /*argno*/, char* /*dst*/, std::uint32_t /*arg*/, bool /*f1*/, bool /*f2*/,
                             PDisInfo /*disInfo*/, char* /*disLine*/) {}

void MDisasm::OutputMemAdr16(int /*argno*/, char* /*dst*/, std::uint32_t /*arg*/, bool /*f1*/, bool /*f2*/,
                             PDisInfo /*disInfo*/, char* /*disLine*/) {}

void MDisasm::FormatArg(int /*argno*/, std::uint32_t /*cmd*/, std::uint32_t /*arg*/, PDisInfo /*disInfo*/,
                        char* /*disLine*/) {}

}  // namespace disasm
}  // namespace idr
