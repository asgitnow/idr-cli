#include "idr/decompile.h"

#include "core/address.h"
#include "decompile/decompile_bridge.h"

#include <algorithm>
#include <cassert>
#include <cstring>

namespace idr {
namespace decompile {

Decompiler::Decompiler(DecompileEnv* env) : env_(env) {
    owned_de_flags_.assign(static_cast<std::size_t>(env->size + 1), 0);
    de_flags = owned_de_flags_.data();
}

Decompiler::~Decompiler() = default;

bool Decompiler::checkPrototype(InfoRec* rec) {
    if (!rec || !rec->procInfo()) {
        return false;
    }
    for (const ArgInfo& arg : rec->procInfo()->args) {
        if (arg.type_def.empty()) {
            return false;
        }
    }
    if (rec->kind == ikFunc && rec->type.empty()) {
        return false;
    }
    return true;
}

bool Decompiler::init(DWord from_adr) {
    const int from_pos = bridgeAdr2Pos(from_adr);
    assert(from_pos >= 0);

    if (bridgeIsFlagSet(cfImport, from_pos)) {
        return true;
    }

    InfoRec* rec = bridgeGetInfoRec(from_adr);
    if (!checkPrototype(rec)) {
        return false;
    }

    int ret_size = 0;
    const std::uint8_t ret_kind =
        rec->kind == ikFunc ? getTypeKind(rec->type, &ret_size) : static_cast<std::uint8_t>(0);

    DecompileItem item{};
    initItem(&item);
    for (int n = 16; n < 24; ++n) {
        setRegItem(n, &item);
    }

    esp_ = static_cast<int>(env_->stack_size);
    top_ = 0;
    for (int n = 0; n < 8; ++n) {
        fSet(n, &item);
    }

    const std::uint8_t call_kind = rec->procInfo()->flags & 7;
    const int args_num = static_cast<int>(rec->procInfo()->args.size());

    if (call_kind == 0) {
        int ndx = 0;
        for (int n = 0; n < args_num; ++n) {
            const ArgInfo& arg = rec->procInfo()->args[static_cast<std::size_t>(n)];
            initItem(&item);
            item.flags = kIfArg;
            if (arg.tag == 0x22) {
                item.flags |= kIfVar;
            }
            int arg_size = 4;
            const std::uint8_t kind = getTypeKind(arg.type_def, &arg_size);
            item.type = arg.type_def;
            item.name = env_->getArgName(&arg);
            item.value = item.name;

            if (kind == ikFloat && arg.tag != 0x22) {
                int bytes = arg.size;
                while (bytes > 0) {
                    push(&item);
                    bytes -= 4;
                }
                continue;
            }

            if (ndx >= 0 && ndx <= 2) {
                const int rn = ndx ? 19 - ndx : 16;
                setRegItem(rn, &item);
                ++ndx;
            } else {
                push(&item);
            }
        }

        if (ret_kind == ikLString || ret_kind == ikRecord) {
            initItem(&item);
            item.flags = kIfArg | kIfVar;
            item.type = rec->type;
            item.name = "Result";
            item.value = item.name;
            if (ndx >= 0 && ndx <= 2) {
                const int rn = ndx ? 19 - ndx : 16;
                setRegItem(rn, &item);
            } else {
                push(&item);
            }
        }
    } else if (call_kind == 3 || call_kind == 1) {
        for (int n = args_num - 1; n >= 0; --n) {
            const ArgInfo& arg = rec->procInfo()->args[static_cast<std::size_t>(n)];
            initItem(&item);
            item.flags = kIfArg;
            if (arg.tag == 0x22) {
                item.flags |= kIfVar;
            }
            item.type = arg.type_def;
            item.name = env_->getArgName(&arg);
            item.value = item.name;
            push(&item);
        }
    } else if (call_kind == 2) {
        for (int n = 0; n < args_num; ++n) {
            const ArgInfo& arg = rec->procInfo()->args[static_cast<std::size_t>(n)];
            initItem(&item);
            item.flags = kIfArg;
            if (arg.tag == 0x22) {
                item.flags |= kIfVar;
            }
            item.type = arg.type_def;
            item.name = env_->getArgName(&arg);
            item.value = item.name;
            push(&item);
        }
    }

    initItem(&item);
    push(&item);
    return true;
}

void Decompiler::initFlags() {
    std::memset(de_flags, 0, static_cast<std::size_t>(env_->size + 1));
    const int ap = bridgeAdr2Pos(env_->start_adr);
    for (int n = ap; n < ap + env_->size + 1; ++n) {
        if (bridgeIsFlagSet(cfLoc, n)) {
            if (InfoRec* rec = bridgeGetInfoRec(bridgePos2Adr(n))) {
                rec->counter = 0;
            }
        }
        bridgeClearFlag(cfPass, n);
    }
}

void Decompiler::setStop(DWord adr) {
    de_flags[adr - env_->start_adr] = 1;
}

void Decompiler::clearStop(DWord adr) {
    de_flags[adr - env_->start_adr] = 0;
}

void Decompiler::setDeFlags(Byte* src) {
    if (src) {
        std::memcpy(de_flags, src, static_cast<std::size_t>(env_->size + 1));
    }
}

void Decompiler::setStackPointers(Decompiler* src) {
    top_ = src->top_;
    esp_ = src->esp_;
}

void Decompiler::setRegItem(int idx, DecompileItem* val) {
    int reg_idx = 0;
    if (idx >= 16) {
        reg_idx = idx - 16;
        env_->reg_info[reg_idx].size = 4;
    } else if (idx >= 8) {
        reg_idx = idx - 8;
        env_->reg_info[reg_idx].size = 2;
    } else if (idx >= 4) {
        reg_idx = idx - 4;
        env_->reg_info[reg_idx].size = 1;
    } else {
        reg_idx = idx;
        env_->reg_info[reg_idx].size = 1;
    }

    env_->reg_info[reg_idx].flags = val->flags;
    env_->reg_info[reg_idx].precedence = val->precedence;
    env_->reg_info[reg_idx].offset = val->offset;
    env_->reg_info[reg_idx].int_value = val->int_value;
    env_->reg_info[reg_idx].value = val->value;
    env_->reg_info[reg_idx].value1 = val->value1;
    env_->reg_info[reg_idx].type = val->type;
    env_->reg_info[reg_idx].name = val->name;
}

void Decompiler::getRegItem(int idx, DecompileItem* dst) {
    assert(idx >= 0 && idx < 24);
    int reg_idx = 0;
    if (idx >= 16) {
        reg_idx = idx - 16;
    } else if (idx >= 8) {
        reg_idx = idx - 8;
    } else if (idx >= 4) {
        reg_idx = idx - 4;
    } else {
        reg_idx = idx;
    }

    const DecompileItem& src = env_->reg_info[reg_idx];
    dst->flags = src.flags;
    dst->precedence = src.precedence;
    dst->size = src.size;
    dst->offset = src.offset;
    dst->int_value = src.int_value;
    dst->value = src.value;
    dst->value1 = src.value1;
    dst->type = src.type;
    dst->name = src.name;
}

IdrString Decompiler::getRegType(int idx) {
    if (idx >= 16) {
        return env_->reg_info[idx - 16].type;
    }
    if (idx >= 8) {
        return env_->reg_info[idx - 8].type;
    }
    if (idx >= 4) {
        return env_->reg_info[idx - 4].type;
    }
    return env_->reg_info[idx].type;
}

void Decompiler::push(DecompileItem* item) {
    if (esp_ < 4) {
        env_->err_adr = DecompileSession::current()->curProcAdr();
        throw std::runtime_error("Stack underflow in Decompiler::push");
    }
    esp_ -= 4;
    env_->stack[static_cast<std::size_t>(esp_)] = *item;
}

DecompileItem* Decompiler::pop() {
    if (esp_ == static_cast<int>(env_->stack_size)) {
        env_->err_adr = DecompileSession::current()->curProcAdr();
        throw std::runtime_error("Stack empty in Decompiler::pop");
    }
    DecompileItem* item = &env_->stack[static_cast<std::size_t>(esp_)];
    esp_ += 4;
    return item;
}

DecompileItem* Decompiler::fGet(int idx) {
    return &env_->f_stack[(top_ + idx) & 7];
}

void Decompiler::fSet(int idx, DecompileItem* val) {
    env_->f_stack[(top_ + idx) & 7] = *val;
}

void Decompiler::fXch(int idx1, int idx2) {
    DecompileItem tmp = *fGet(idx1);
    *fGet(idx1) = *fGet(idx2);
    *fGet(idx2) = tmp;
}

void Decompiler::fPush(DecompileItem* val) {
    top_ = (top_ - 1) & 7;
    fSet(0, val);
}

DecompileItem* Decompiler::fPop() {
    DecompileItem* item = fGet(0);
    top_ = (top_ + 1) & 7;
    return item;
}

}  // namespace decompile
}  // namespace idr
