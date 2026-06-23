#include "decompile/decompile_bridge.h"

#include "analyze/analyze_util.h"

namespace idr {
namespace decompile {

namespace {

analyze::AnalyzeContext& ctx() {
    auto* s = DecompileSession::current();
    if (!s) {
        throw std::runtime_error("DecompileSession not active");
    }
    return s->analyze();
}

}  // namespace

InfoRec* bridgeGetInfoRec(DWord adr) {
    return ctx().getInfoRecByAdr(adr);
}

int bridgeAdr2Pos(DWord adr) {
    return ctx().adr2Pos(adr);
}

DWord bridgePos2Adr(int pos) {
    return ctx().pos2Adr(pos);
}

bool bridgeIsFlagSet(DWord flag, int pos) {
    return ctx().isFlagSet(flag, pos);
}

void bridgeSetFlag(DWord flag, int pos) {
    ctx().setFlag(flag, pos);
}

void bridgeClearFlag(DWord flag, int pos) {
    ctx().clearFlag(flag, pos);
}

void bridgeSetFlags(DWord flag, int pos, int num) {
    ctx().setFlags(flag, pos, num);
}

bool bridgeIsValidImageAdr(DWord adr) {
    return ctx().isValidImageAdr(adr);
}

bool bridgeIsValidCodeAdr(DWord adr) {
    return ctx().isValidCodeAdr(adr);
}

int bridgeGetProcSize(DWord from_adr) {
    return analyze::queryProcSize(ctx(), from_adr);
}

int bridgeGetNearestUpInstruction(int pos) {
    return ctx().getNearestUpInstruction(pos);
}

int bridgeIsTryBegin(DWord from_adr, DWord* end_adr) {
    return ctx().isTryBegin(from_adr, end_adr);
}

int bridgeIsTryBegin0(DWord from_adr, DWord* end_adr) {
    return ctx().isTryBegin0(from_adr, end_adr);
}

MethodRec* bridgeGetMethodInfo(DWord class_adr, char kind, int method_ofs) {
    return analyze::queryMethodInfo(ctx(), class_adr, kind, method_ofs);
}

InfoRec* bridgeAddToBSSInfos(DWord adr, const IdrString& name, const IdrString& type_name) {
    InfoRec* rec = ctx().getOrCreateInfoRec(ctx().adr2Pos(adr), ikRefine);
    if (rec) {
        if (!name.empty()) {
            rec->setName(name);
        }
        if (!type_name.empty()) {
            rec->type = type_name;
        }
    }
    return rec;
}

void bridgeAddPicode(int pos, Byte op, const IdrString& name, int ofs) {
    InfoRec* rec = ctx().getInfoRec(pos);
    if (!rec) {
        return;
    }
    if (!rec->picode) {
        rec->picode = std::make_unique<Picode>();
    }
    rec->picode->op = op;
    rec->picode->ofs.offset = ofs;
    rec->picode->name = name;
}

bool bridgeManualInput(const IdrString& /*caption*/, const IdrString& /*prompt*/, IdrString& value) {
    value.clear();
    return false;
}

namespace {

constexpr int kIdxToIdx32Tab[24] = {
    16, 17, 18, 19, 16, 17, 18, 19, 16, 17, 18, 19, 20, 21, 22, 23,
    16, 17, 18, 19, 20, 21, 22, 23,
};

}  // namespace

int bridgeGetReg32Idx(int idx) {
    if (idx < 0 || idx >= 24) {
        return idx;
    }
    return kIdxToIdx32Tab[idx];
}

bool bridgeIsSameRegister(int idx1, int idx2) {
    return bridgeGetReg32Idx(idx1) == bridgeGetReg32Idx(idx2);
}

int bridgeBranchGetPrevInstructionType(DWord from_adr, DWord* jmp_adr, LoopInfo* loop_info) {
    *jmp_adr = 0;
    int pos = bridgeGetNearestUpInstruction(bridgeAdr2Pos(from_adr));
    if (pos < 0) {
        return -1;
    }

    disasm::DisInfo dis{};
    ctx().disasm().Disassemble(ctx().code() + pos, static_cast<std::int64_t>(bridgePos2Adr(pos)), &dis, nullptr);
    if (!dis.Branch) {
        return 0;
    }
    if (isExit(dis.Immediate)) {
        return 0;
    }
    if (dis.Conditional) {
        if (dis.Immediate > ctx().codeBase() + static_cast<DWord>(pos)) {
            if (loop_info && loop_info->break_adr == dis.Immediate) {
                return 0;
            }
            return 1;
        }
        return 2;
    }
    if (dis.Immediate > ctx().codeBase() + static_cast<DWord>(pos)) {
        *jmp_adr = dis.Immediate;
        return 3;
    }
    if (bridgeIsFlagSet(cfFinally, pos)) {
        pos = bridgeGetNearestUpInstruction(bridgeAdr2Pos(dis.Immediate));
        ctx().disasm().Disassemble(ctx().code() + pos, static_cast<std::int64_t>(bridgePos2Adr(pos)), &dis,
                                   nullptr);
        if (dis.Immediate == from_adr) {
            return 0;
        }
        *jmp_adr = dis.Immediate;
        return 3;
    }
    return 4;
}

}  // namespace decompile
}  // namespace idr
