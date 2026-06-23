#pragma once

// Disassembler interface migrated from Disasm.h (T-020).
// Backends: disasm_win32.cpp (dis.dll) | disasm_zydis.cpp (Zydis, T-100).
// CMake: -DIDR_DISASM_BACKEND=win32|zydis (default: win32 on Win32, else zydis).

#include <cstdint>
#include <mutex>

#ifdef _WIN32
#include <windows.h>
#else
using HINSTANCE = void*;
#endif

namespace idr {
namespace disasm {

constexpr int kAsmMaxCopLen = 12;

// Instruction type
constexpr int itUnknown = 0;
constexpr int itTransfer = 1;
constexpr int itArifm = 2;
constexpr int itLogic = 3;
constexpr int itControl = 4;
constexpr int itString = 5;
constexpr int itFloat = 6;

struct DisInfo {
    char Mnem[32]{};
    char Op1[64]{};
    bool Float{};
    bool Call{};
    bool Branch{};
    bool Conditional{};
    bool Ret{};
    int OpRegIdx[3]{};
    int BaseReg{};
    int IndxReg{};
    int Scale{};
    std::uint32_t Offset{};
    std::uint32_t Immediate{};
    std::uint8_t OpSize{};
    char sSize[32]{};
    int RepPrefix{};
    int SegPrefix{};
    std::uint8_t OpNum{};
    std::uint8_t OpType[3]{};
};

using PDisInfo = DisInfo*;

// Legacy alias for migration compatibility.
using DISINFO = DisInfo;
using PDISINFO = PDisInfo;

constexpr std::uint8_t otUND = 0;
constexpr std::uint8_t otIMM = 1;
constexpr std::uint8_t otREG = 2;
constexpr std::uint8_t otMEM = 3;
constexpr std::uint8_t otFST = 4;

constexpr std::uint8_t OP_RESET = 0x80;
constexpr std::uint8_t OP_A2 = 0x40;

constexpr std::uint8_t OP_UNK = 0;
constexpr std::uint8_t OP_ADC = 0x81;
constexpr std::uint8_t OP_ADD = 0xC2;
constexpr std::uint8_t OP_AND = 0xC3;
constexpr std::uint8_t OP_BT = 0x44;
constexpr std::uint8_t OP_BTC = 0x45;
constexpr std::uint8_t OP_BTR = 0x46;
constexpr std::uint8_t OP_BTS = 0x47;
constexpr std::uint8_t OP_CDQ = 0x88;
constexpr std::uint8_t OP_CMP = 0x49;
constexpr std::uint8_t OP_DEC = 0x8A;
constexpr std::uint8_t OP_DIV = 0x8B;
constexpr std::uint8_t OP_IDIV = 0xCC;
constexpr std::uint8_t OP_IMUL = 0xCD;
constexpr std::uint8_t OP_INC = 0x8E;
constexpr std::uint8_t OP_JMP = 0x8F;
constexpr std::uint8_t OP_LEA = 0xD0;
constexpr std::uint8_t OP_MOV = 0xD1;
constexpr std::uint8_t OP_MOVS = 0x92;
constexpr std::uint8_t OP_MUL = 0x93;
constexpr std::uint8_t OP_NEG = 0x94;
constexpr std::uint8_t OP_OR = 0xD5;
constexpr std::uint8_t OP_POP = 0x96;
constexpr std::uint8_t OP_PUSH = 0x97;
constexpr std::uint8_t OP_SAR = 0x98;
constexpr std::uint8_t OP_SBB = 0x99;
constexpr std::uint8_t OP_SET = 0x9A;
constexpr std::uint8_t OP_SUB = 0x9B;
constexpr std::uint8_t OP_TEST = 0x5C;
constexpr std::uint8_t OP_XCHG = 0xDD;
constexpr std::uint8_t OP_XOR = 0xDE;
constexpr std::uint8_t OP_SHR = 0x9F;
constexpr std::uint8_t OP_SAL = 0xA0;
constexpr std::uint8_t OP_SHL = 0xA1;
constexpr std::uint8_t OP_NOT = 0xA2;

// Zydis backend: map Intel syntax to legacy dis.dll LST text (export parity).
void normalizeLegacyDisLine(char* disLine);

class MDisasm {
public:
    MDisasm();
    ~MDisasm();

    int Init();
    int Disassemble(std::uint32_t fromAdr, PDisInfo disInfo, char* disLine);
    int Disassemble(std::uint8_t* from, std::int64_t address, PDisInfo disInfo, char* disLine,
                    int maxBytes = 0x64);
    int GetRegister(char* reg);

    HINSTANCE hModule{};

    std::uint8_t GetOp(char* mnem);
    int GetOpType(char* op);

private:
    // dis.dll internal state (disasm_dis_layout.h) — win32 backend only; not used by analyze/export.
    std::uint8_t GetCop();
    std::uint8_t GetCop1();
    std::uint8_t GetPostByte();
    void SetPostByte(std::uint8_t b);
    void SetOffset(std::uint32_t ofs);
    void GetInstrBytes(std::uint8_t* dst);
    const char* GetSizeString(int size);

    bool GetAddressSize();
    bool GetOperandSize();
    std::uint8_t GetSegPrefix();
    std::uint8_t GetRepPrefix();
    std::uint8_t GetPostByteMod();
    int GetPostByteReg();
    int GetPostByteRm();
    void FormatInstr(PDisInfo disInfo, char* disLine);
    void FormatArg(int argno, std::uint32_t cmd, std::uint32_t arg, PDisInfo disInfo, char* disLine);
    int OutputGeneralRegister(char* dst, int reg, int size);
    void OutputHex(char* dst, std::uint32_t val);
    std::uint32_t GetAddress();
    void OutputSegPrefix(char* dst, PDisInfo disInfo);
    int EvaluateOperandSize();
    void OutputSizePtr(int size, bool mm, PDisInfo disInfo, char* disLine);
    void OutputMemAdr16(int argno, char* dst, std::uint32_t arg, bool f1, bool f2, PDisInfo disInfo, char* disLine);
    void OutputMemAdr32(int argno, char* dst, std::uint32_t arg, bool f1, bool f2, PDisInfo disInfo, char* disLine);

#ifdef _WIN32
    friend void disasm_detail_formatInstr(MDisasm* self, PDisInfo disInfo, char* disLine);
#endif

    void* dis_{nullptr};
    std::mutex mutex_;

#ifdef _WIN32
    using PdisNewFn = void*(__stdcall*)(int);
    using CchFormatInstrFn = int(__stdcall*)(char*, void*);
    using DistFn = int(__stdcall*)();

    PdisNewFn pfnPdisNew_{nullptr};
    CchFormatInstrFn pfnCchFormatInstr_{nullptr};
    DistFn pfnDist_{nullptr};
#endif
};

}  // namespace disasm
}  // namespace idr

// Legacy macros (Disasm.h compatibility).
#define ASMMAXCOPLEN idr::disasm::kAsmMaxCopLen
