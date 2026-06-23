#include "idr/decompile.h"

#include "core/address.h"
#include "decompile/decompile_bridge.h"

#include <cstring>

#include <memory>

namespace idr {
namespace decompile {

using disasm::OP_CMP;
using disasm::OP_MOV;
using disasm::OP_POP;
using disasm::OP_PUSH;
using disasm::OP_TEST;
using disasm::OP_XOR;
using disasm::otIMM;
using disasm::otREG;

namespace {

analyze::AnalyzeContext& ctx() {
    return DecompileSession::current()->analyze();
}

}  // namespace

DWord Decompiler::decompile(DWord from_adr, DWord flags, LoopInfo* loop_info) {
    const int from_pos = bridgeAdr2Pos(from_adr);
    IdrString line = "//" + address::val2Str8(from_adr);
    if (bridgeIsFlagSet(cfPass, from_pos)) {
        line += "??? And ???";
    }
    env_->addToBody(line);

    int cur_pos = from_pos;
    DWord cur_adr = from_adr;
    const int proc_size = bridgeGetProcSize(env_->start_adr);

    while (true) {
        if (de_flags[cur_adr - env_->start_adr] == 1) {
            bridgeSetFlag(cfPass, from_pos);
            break;
        }

        if (bridgeIsFlagSet(cfTry, cur_pos)) {
            cur_adr = decompileTry(cur_adr, flags, loop_info);
            cur_pos = bridgeAdr2Pos(cur_adr);
            continue;
        }

        if (bridgeIsFlagSet(cfLoop, cur_pos)) {
            InfoRec* rec_n = bridgeGetInfoRec(cur_adr);
            if (rec_n && !bridgeIsFlagSet(cfFrame, cur_pos)) {
                int num = 0;
                for (const XrefRec& xref : rec_n->xrefs) {
                    if (xref.adr + xref.offset < cur_adr) {
                        ++num;
                    }
                }
                if (rec_n->counter < rec_n->xrefs.size() - static_cast<std::size_t>(num)) {
                    ++rec_n->counter;
                    LoopInfo* loop = getLoopInfo(static_cast<int>(cur_adr));
                    if (!loop) {
                        env_->err_adr = cur_adr;
                        throw std::runtime_error("Control flow under construction");
                    }

                    auto de = std::make_unique<Decompiler>(env_);
                    de->setStackPointers(this);
                    de->setDeFlags(de_flags);

                    if (loop->kind == 'F' && loop->for_info) {
                        IdrString for_line = "for ";
                        if (loop->for_info->no_var) {
                            if (loop->for_info->cnt_info.idx_type == kItReg) {
                                for_line += getDecompilerRegisterName(loop->for_info->cnt_info.idx_value);
                            } else if (loop->for_info->cnt_info.idx_type == kItLvar) {
                                for_line += env_->getLvarName(loop->for_info->cnt_info.idx_value, "Integer");
                            }
                        } else {
                            if (loop->for_info->var_info.idx_type == kItReg) {
                                for_line += getDecompilerRegisterName(loop->for_info->var_info.idx_value);
                            } else if (loop->for_info->var_info.idx_type == kItLvar) {
                                for_line += env_->getLvarName(loop->for_info->var_info.idx_value, "Integer");
                            }
                        }
                        for_line += " := " + loop->for_info->from + " ";
                        if (loop->for_info->down) {
                            for_line += "down";
                        }
                        for_line += "to " + loop->for_info->to + " do";
                        env_->addToBody(for_line);
                        de->setStop(static_cast<DWord>(loop->for_info->stop_adr));
                        env_->addToBody("begin");
                        cur_adr = de->decompile(cur_adr, 0, loop);
                        env_->addToBody("end");
                    } else {
                        de->setStop(loop->break_adr);
                        if (loop->kind == 'R') {
                            env_->addToBody("repeat");
                        } else {
                            env_->addToBody("while () do");
                            env_->addToBody("begin");
                        }
                        cur_adr = de->decompile(cur_adr, 0, loop);
                        if (loop->kind == 'R') {
                            env_->addToBody("until");
                        } else {
                            env_->addToBody("end");
                        }
                    }

                    if (cur_adr > loop->break_adr) {
                        env_->err_adr = cur_adr;
                        delete loop;
                        throw std::runtime_error("Loop->desynchronization");
                    }
                    cur_adr = loop->break_adr;
                    cur_pos = bridgeAdr2Pos(cur_adr);
                    delete loop;
                    continue;
                }
            }
        }

        const int instr_len =
            ctx().disasm().Disassemble(ctx().code() + cur_pos, static_cast<std::int64_t>(cur_adr), &dis_info, nullptr);
        if (instr_len <= 0) {
            env_->addToBody("???");
            ++cur_pos;
            ++cur_adr;
            continue;
        }

        if (bridgeIsFlagSet(cfDSkip, cur_pos)) {
            cur_pos += instr_len;
            cur_adr += static_cast<DWord>(instr_len);
            continue;
        }

        const DWord mnem_tag = *reinterpret_cast<const DWord*>(dis_info.Mnem);
        if (mnem_tag == static_cast<DWord>('tiaw') || mnem_tag == static_cast<DWord>('fhas')) {
            cur_pos += instr_len;
            cur_adr += static_cast<DWord>(instr_len);
            continue;
        }

        const Byte op = ctx().disasm().GetOp(dis_info.Mnem);

        if (bridgeIsFlagSet(cfSkip, cur_pos)) {
            if ((op == OP_TEST || op == OP_CMP || dis_info.Call) && (flags & (kCfConstructor | kCfDestructor))) {
                while (true) {
                    if ((op == OP_TEST || op == OP_CMP) && bridgeIsFlagSet(cfLoc, cur_pos)) {
                        break;
                    }
                    cur_pos += instr_len;
                    cur_adr += static_cast<DWord>(instr_len);
                    if (dis_info.Call && !bridgeIsFlagSet(cfSkip, cur_pos)) {
                        break;
                    }
                    const int next_len = ctx().disasm().Disassemble(
                        ctx().code() + cur_pos, static_cast<std::int64_t>(cur_adr), nullptr, nullptr);
                    if (!next_len) {
                        env_->addToBody("???");
                        ++cur_pos;
                        ++cur_adr;
                        continue;
                    }
                    break;
                }
                continue;
            }
            if (flags & (kCfFinally | kCfExcept)) {
                cur_pos += instr_len;
                cur_adr += static_cast<DWord>(instr_len);
                continue;
            }
        }

        if (dis_info.Branch) {
            if (dis_info.Conditional) {
                cur_pos += instr_len;
                cur_adr += static_cast<DWord>(instr_len);
                continue;
            }

            if (bridgeIsFlagSet(cfSwitch, cur_pos)) {
                env_->addToBody("case ? of");
                cur_adr = decompileCaseEnum(cur_adr, 0, loop_info);
                env_->addToBody("end");
                cur_pos = bridgeAdr2Pos(cur_adr);
                continue;
            }

            if (de_flags[dis_info.Immediate - env_->start_adr] == 1) {
                if (isExit(dis_info.Immediate)) {
                    env_->addToBody("Exit;");
                }
                if (loop_info && loop_info->break_adr == dis_info.Immediate) {
                    env_->addToBody("Break;");
                }
                cur_pos += instr_len;
                cur_adr += static_cast<DWord>(instr_len);
                break;
            }

            cur_pos += instr_len;
            cur_adr += static_cast<DWord>(instr_len);
            if (de_flags[cur_adr - env_->start_adr] == 1) {
                if (isExit(dis_info.Immediate)) {
                    env_->addToBody("Exit;");
                }
                if (loop_info && loop_info->break_adr == dis_info.Immediate) {
                    env_->addToBody("Break;");
                }
            }
            continue;
        }

        if (op == OP_CMP || op == OP_TEST) {
            const int s_pos = cur_pos;
            const DWord s_adr = cur_adr;
            cur_pos += instr_len;
            cur_adr += static_cast<DWord>(instr_len);
            simulateInstr2(s_adr, op);
            const int cmp_res = getCmpInfo(cur_adr);
            cmp_info.O = cmp_op;
            if (cmp_res == kCmpFailed) {
                continue;
            }
            if (cmp_res == kCmpBranch && !(flags & kCfBjl)) {
                const int jcc_len = ctx().disasm().Disassemble(
                    ctx().code() + cur_pos, static_cast<std::int64_t>(cur_adr), &dis_info, nullptr);
                if (jcc_len <= 0) {
                    continue;
                }
                if (dis_info.Immediate < cur_adr) {
                    env_->addToBody("if (" + cmp_info.L + " " + getDirectCondition(cmp_info.O) + " " + cmp_info.R +
                                    ") then Continue;");
                    cur_pos += jcc_len;
                    cur_adr += static_cast<DWord>(jcc_len);
                    continue;
                }
                if (loop_info && loop_info->break_adr == dis_info.Immediate) {
                    env_->addToBody("if (" + cmp_info.L + " " + getDirectCondition(cmp_info.O) + " " + cmp_info.R +
                                    ") then Break;");
                    cur_pos += jcc_len;
                    cur_adr += static_cast<DWord>(jcc_len);
                    continue;
                }
                DWord jmp_adr = 0;
                const int br_type = bridgeBranchGetPrevInstructionType(cmp_adr, &jmp_adr, loop_info);
                cur_adr += static_cast<DWord>(jcc_len);
                cur_adr = static_cast<DWord>(
                    analyzeConditions(br_type, cur_adr, s_adr, jmp_adr, loop_info, dis_info.Float));
                cur_pos = bridgeAdr2Pos(cur_adr);
                continue;
            }
            if (cmp_res == kCmpSet) {
                simulateInstr1(cur_adr, ctx().disasm().GetOp(dis_info.Mnem));
                continue;
            }
        }

        if (dis_info.Call) {
            simulateCall(cur_adr, dis_info.Immediate, instr_len, nullptr, 0);
            cur_pos += instr_len;
            cur_adr += static_cast<DWord>(instr_len);
            continue;
        }

        if (op == OP_MOV) {
            simulateInstr2(cur_adr, op);
            cur_pos += instr_len;
            cur_adr += static_cast<DWord>(instr_len);
            continue;
        }

        if (dis_info.Ret) {
            esp_ += 4;
            cur_pos += instr_len;
            cur_adr += static_cast<DWord>(instr_len);
            if (proc_size && cur_pos - from_pos < proc_size) {
                env_->addToBody("Exit;");
            }
            was_ret = true;
            bridgeSetFlag(cfPass, bridgeAdr2Pos(from_adr));
            break;
        }

        if (op == OP_PUSH) {
            simulatePush(cur_adr, false);
            cur_pos += instr_len;
            cur_adr += static_cast<DWord>(instr_len);
            continue;
        }

        if (op == OP_POP) {
            simulatePop(cur_adr);
            cur_pos += instr_len;
            cur_adr += static_cast<DWord>(instr_len);
            continue;
        }

        cur_pos += instr_len;
        cur_adr += static_cast<DWord>(instr_len);
    }

    return cur_adr;
}

}  // namespace decompile
}  // namespace idr
