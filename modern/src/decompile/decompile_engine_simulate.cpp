#include "idr/decompile.h"

#include "core/address.h"
#include "decompile/decompile_bridge.h"

#include <cstring>

namespace idr {
namespace decompile {

using disasm::OP_MOV;
using disasm::OP_XOR;
using disasm::otIMM;
using disasm::otREG;

void Decompiler::simulatePush(DWord /*cur_adr*/, bool show_comment) {
    if (dis_info.OpType[0] == otIMM) {
        DecompileItem item{};
        initItem(&item);
        item.flags = kIfIntVal;
        item.int_value = dis_info.Immediate;
        push(&item);
        return;
    }
    if (dis_info.OpType[0] == otREG) {
        const int idx = dis_info.OpRegIdx[0];
        if (idx == 20) {
            DecompileItem item{};
            initItem(&item);
            item.flags = kIfStackPtr;
            item.int_value = static_cast<DWord>(esp_);
            push(&item);
            return;
        }
        DecompileItem item{};
        getRegItem(idx, &item);
        push(&item);
        if (show_comment) {
            env_->addToBody("//push " + getDecompilerRegisterName(idx));
        }
        return;
    }
}

void Decompiler::simulatePop(DWord /*cur_adr*/) {
    if (esp_ == static_cast<int>(env_->stack_size)) {
        // Unmatched pop (e.g. stdcall/cdecl stack cleanup after call) — ignore.
        return;
    }
    DecompileItem* item = pop();
    if (dis_info.OpType[0] == otREG) {
        setRegItem(dis_info.OpRegIdx[0], item);
    }
    (void)item;
}

void Decompiler::simulateInstr2RegReg(DWord /*cur_adr*/, Byte op) {
    DecompileItem src{};
    DecompileItem dst{};
    getRegItem(dis_info.OpRegIdx[1], &src);
    getRegItem(dis_info.OpRegIdx[0], &dst);

    if (op == OP_MOV) {
        assignItem(&dst, &src);
        setRegItem(dis_info.OpRegIdx[0], &dst);
        return;
    }
    if (op == OP_XOR && dis_info.OpRegIdx[0] == dis_info.OpRegIdx[1]) {
        initItem(&dst);
        dst.flags = kIfIntVal;
        setRegItem(dis_info.OpRegIdx[0], &dst);
    }
}

void Decompiler::simulateInstr2RegImm(DWord /*cur_adr*/, Byte op) {
    DecompileItem dst{};
    getRegItem(dis_info.OpRegIdx[0], &dst);
    if (op == OP_MOV) {
        initItem(&dst);
        dst.flags = kIfIntVal;
        dst.int_value = dis_info.Immediate;
        setRegItem(dis_info.OpRegIdx[0], &dst);
    }
}

void Decompiler::simulateInstr2(DWord cur_adr, Byte op) {
    if (dis_info.OpType[0] == otREG) {
        if (dis_info.OpType[1] == otIMM) {
            simulateInstr2RegImm(cur_adr, op);
            return;
        }
        if (dis_info.OpType[1] == otREG) {
            simulateInstr2RegReg(cur_adr, op);
            return;
        }
    }
}

bool Decompiler::simulateCall(DWord /*cur_adr*/, DWord call_adr, int /*instr_len*/, MethodRec* rec_m,
                              DWord /*class_adr*/) {
    if (!bridgeIsValidCodeAdr(call_adr)) {
        return false;
    }

    InfoRec* rec = bridgeGetInfoRec(call_adr);
    if (!rec) {
        return false;
    }

    IdrString name = rec_m ? rec_m->name : rec->getName();
    if (name.empty()) {
        name = getDefaultProcName(call_adr);
    }

    if (sameText(name, "@AbstractError")) {
        env_->err_adr = DecompileSession::current()->curProcAdr();
        throw std::runtime_error("Pure Virtual Call");
    }

    if (bridgeIsFlagSet(cfImport, bridgeAdr2Pos(call_adr)) && !checkPrototype(rec)) {
        env_->addToBody(rec->getName() + "(...);//Import");
        return false;
    }

    IdrString line = name + "(...);";
    env_->addToBody(line);

    int ret_bytes = 0;
    if (rec->procInfo()) {
        ret_bytes = rec->procInfo()->ret_bytes;
        const std::uint8_t call_kind = rec->procInfo()->flags & 7;
        const int args_num = static_cast<int>(rec->procInfo()->args.size());
        if ((call_kind == 3 || call_kind == 2 || call_kind == 1) && !ret_bytes) {
            ret_bytes = args_num * 4;
        }
    }
    esp_ += ret_bytes;
    return false;
}

void Decompiler::simulateInstr1(DWord, Byte) {}
void Decompiler::simulateInstr2RegMem(DWord, Byte) {}
void Decompiler::simulateInstr2MemImm(DWord, Byte) {}
void Decompiler::simulateInstr2MemReg(DWord, Byte) {}
void Decompiler::simulateInstr3(DWord, Byte) {}
void Decompiler::simulateFloatInstruction(DWord) {}
void Decompiler::simulateFormatCall() {}
void Decompiler::simulateInherited(DWord) {}
bool Decompiler::simulateSysCall(const IdrString&, DWord, int) {
    return false;
}
void Decompiler::getMemItem(int, DecompileItem*, Byte) {}

DWord Decompiler::decompileTry(DWord from_adr, DWord, LoopInfo*) {
    env_->addToBody("try");
    env_->addToBody("  // [7b] try/finally body pending");
    env_->addToBody("except");
    return from_adr;
}

DWord Decompiler::decompileCaseEnum(DWord from_adr, int, LoopInfo*) {
    return from_adr;
}

DWord Decompiler::decompileGeneralCase(DWord from_adr, DWord, LoopInfo*, int) {
    return from_adr;
}

void Decompiler::markCaseEnum(DWord) {}
void Decompiler::markGeneralCase(DWord) {}

int Decompiler::getArrayFieldOffset(const IdrString&, int, int, IdrString&, IdrString&) {
    return 0;
}

IdrString Decompiler::getSysCallAlias(const IdrString& name) {
    return name;
}

}  // namespace decompile
}  // namespace idr
