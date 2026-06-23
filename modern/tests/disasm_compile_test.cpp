#include <idr/disasm.h>

#include <cassert>
#include <cstddef>

static_assert(sizeof(idr::disasm::DisInfo::Mnem) == 32, "Mnem size must match Disasm.h");
static_assert(sizeof(idr::disasm::DisInfo::Op1) == 64, "Op1 size must match Disasm.h");
static_assert(idr::disasm::OP_MOV == 0xD1, "OP_MOV must match Disasm.h");
static_assert(idr::disasm::otREG == 2, "otREG must match Disasm.h");

int main() {
    idr::disasm::DisInfo info{};
    info.OpNum = 1;
    info.OpType[0] = idr::disasm::otIMM;
    assert(info.OpNum == 1);
    assert(idr::disasm::kAsmMaxCopLen == ASMMAXCOPLEN);

    return 0;
}
