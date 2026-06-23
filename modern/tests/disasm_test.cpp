#include <idr/disasm.h>

#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifdef _WIN32
#include <windows.h>
#endif

namespace {

void testGetOpMnemonics() {
    using idr::disasm::MDisasm;
    using idr::disasm::OP_JMP;
    using idr::disasm::OP_MOV;
    using idr::disasm::OP_POP;
    using idr::disasm::OP_PUSH;
    using idr::disasm::OP_XOR;

    MDisasm disasm;

    char movMnem[] = "mov";
    char pushMnem[] = "push";
    char popMnem[] = "pop";
    char jmpMnem[] = "jmp";
    char xorMnem[] = "xor";

    assert(disasm.GetOp(movMnem) == OP_MOV);
    assert(disasm.GetOp(pushMnem) == OP_PUSH);
    assert(disasm.GetOp(popMnem) == OP_POP);
    assert(disasm.GetOp(jmpMnem) == OP_JMP);
    assert(disasm.GetOp(xorMnem) == OP_XOR);
}

void testGetRegister() {
    using idr::disasm::MDisasm;

    MDisasm disasm;

    char eaxReg[] = "eax";
    char ebxReg[] = "ebx";
    char badReg[] = "r15";

    assert(disasm.GetRegister(eaxReg) == 0);
    assert(disasm.GetRegister(ebxReg) == 3);
    assert(disasm.GetRegister(badReg) == -1);
}

void testGetOpType() {
    using idr::disasm::MDisasm;
    using idr::disasm::otFST;
    using idr::disasm::otIMM;
    using idr::disasm::otMEM;
    using idr::disasm::otREG;
    using idr::disasm::otUND;

    MDisasm disasm;

    char empty[] = "";
    char imm[] = "1234";
    char reg[] = "eax";
    char mem[] = "[eax]";
    char fst[] = "st(0)";

    assert(disasm.GetOpType(empty) == otUND);
    assert(disasm.GetOpType(imm) == otIMM);
    assert(disasm.GetOpType(reg) == otREG);
    assert(disasm.GetOpType(mem) == otMEM);
    assert(disasm.GetOpType(fst) == otFST);
}

#if defined(IDR_DISASM_BACKEND_WIN32)
bool dllAvailable() {
    if (const char* env = std::getenv("IDR_DIS_DLL")) {
        if (env[0] != '\0') {
            return true;
        }
    }
    if (GetModuleHandleA("dis.dll") != nullptr) {
        return true;
    }
    const HMODULE mod = LoadLibraryA("dis.dll");
    if (mod) {
        FreeLibrary(mod);
        return true;
    }
    return false;
}
#endif

#if defined(IDR_DISASM_BACKEND_ZYDIS)
void testLegacyDisLineFormat() {
    using idr::disasm::normalizeLegacyDisLine;

    char line1[] = "mov esi, 0x1E00005B";
    normalizeLegacyDisLine(line1);
    assert(std::strcmp(line1, "mov         esi,1E00005B") == 0);

    char line2[] = "jmp 0x004016D2";
    normalizeLegacyDisLine(line2);
    assert(std::strcmp(line2, "jmp         004016D2") == 0);

    char line3[] = "bound di, dword ptr [edx]";
    normalizeLegacyDisLine(line3);
    assert(std::strcmp(line3, "bound       di,dword ptr [edx]") == 0);
}
#endif

void testIntegrationSequences() {
    using idr::disasm::MDisasm;
    using idr::disasm::OP_JMP;
    using idr::disasm::OP_MOV;
    using idr::disasm::OP_POP;
    using idr::disasm::OP_PUSH;
    using idr::disasm::OP_XOR;
    using idr::disasm::otREG;

#if defined(IDR_DISASM_BACKEND_WIN32)
    if (!dllAvailable()) {
        std::fprintf(stderr, "SKIP: dis.dll not available (set IDR_DIS_DLL)\n");
        std::exit(77);
    }
#endif

    MDisasm disasm;
    if (!disasm.Init()) {
        std::fprintf(stderr, "SKIP: disasm Init() failed\n");
        std::exit(77);
    }

    struct Case {
        const char* name;
        std::uint8_t bytes[8];
        int len;
        int expectLen;
        const char* expectMnem;
        std::uint8_t expectOpCode;
    };

    const Case cases[] = {
        {"mov eax,ebx", {0x89, 0xD8}, 2, 2, "mov", OP_MOV},
        {"push eax", {0x50}, 1, 1, "push", OP_PUSH},
        {"pop ebx", {0x5B}, 1, 1, "pop", OP_POP},
        {"jmp short", {0xEB, 0x00}, 2, 2, "jmp", OP_JMP},
        {"xor eax,eax", {0x33, 0xC0}, 2, 2, "xor", OP_XOR},
    };

    for (const auto& c : cases) {
        idr::disasm::DisInfo info{};
        char line[256]{};
        const int gotLen = disasm.Disassemble(const_cast<std::uint8_t*>(c.bytes), 0x401000, &info, line);

        assert(gotLen == c.expectLen);
        assert(std::strcmp(info.Mnem, c.expectMnem) == 0);
        assert(disasm.GetOp(info.Mnem) == c.expectOpCode);
        if (c.expectOpCode == OP_MOV || c.expectOpCode == OP_PUSH || c.expectOpCode == OP_POP ||
            c.expectOpCode == OP_XOR) {
            assert(info.OpType[0] == otREG);
        }
        if (c.expectOpCode == OP_MOV) {
            assert(info.OpRegIdx[0] == 16);  // eax
            assert(info.OpRegIdx[1] == 19);  // ebx
        }
        if (c.expectOpCode == OP_JMP) {
            assert(info.Branch);
            assert(info.Immediate == 0x401002);
        }
        assert(line[0] != '\0');
        (void)c.name;
    }
}

}  // namespace

int main() {
    testGetOpMnemonics();
    testGetRegister();
    testGetOpType();

#if defined(IDR_DISASM_BACKEND_ZYDIS)
    testLegacyDisLineFormat();
#endif

#if defined(IDR_DISASM_BACKEND_ZYDIS) || defined(IDR_DISASM_BACKEND_WIN32)
    testIntegrationSequences();
#endif

    return 0;
}
