#include "idr/analyze.h"

#include "kb/kb_util.h"

#include <cstring>

namespace idr {
namespace analyze {

void AnalyzeContext::strapProc(int pos, int proc_idx, ProcInfo* proc_info, bool use_fixups, int proc_size) {
    (void)use_fixups;
    if (!proc_info || pos < 0) {
        return;
    }

    if (proc_info->DumpType == 'D') {
        setFlags(cfData, pos, proc_size);
    } else {
        setFlags(cfCode, pos, proc_size);
        setFlag(cfProcStart, pos);

        InfoRec* rec = getOrCreateInfoRec(pos, ikRefine);
        if (rec->procInfo()) {
            rec->procInfo()->proc_size = proc_size;
        }

        switch (proc_info->MethodKind) {
            case 'C':
                rec->kind = ikConstructor;
                break;
            case 'D':
                rec->kind = ikDestructor;
                break;
            case 'F':
                rec->kind = ikFunc;
                rec->type = proc_info->TypeDef;
                break;
            case 'P':
                rec->kind = ikProc;
                break;
            default:
                break;
        }

        rec->kb_idx = proc_idx;
        rec->setName(proc_info->ProcName);

        if (rec->procInfo()) {
            rec->procInfo()->flags |= proc_info->CallKind;

            const std::uint8_t* p = proc_info->Args;
            if (p) {
                int aa = 0;
                int ss = 8;
                for (int k = 0; k < proc_info->ArgsNum; ++k) {
                    ArgInfo arg{};
                    arg.tag = *p++;
                    const int locflags = *reinterpret_cast<const int*>(p);
                    p += 4;
                    if ((locflags & 7) == 1) {
                        arg.tag = 0x23;
                    }
                    arg.reg = (locflags & 8) != 0;
                    p += 4;  // ndx
                    arg.size = 4;
                    const Word wlen = *reinterpret_cast<const Word*>(p);
                    p += 2;
                    arg.name = IdrString(reinterpret_cast<const char*>(p), wlen);
                    p += wlen + 1;
                    const Word tlen = *reinterpret_cast<const Word*>(p);
                    p += 2;
                    arg.type_def = trim_type_name(IdrString(reinterpret_cast<const char*>(p), tlen));
                    p += tlen + 1;

                    if (idr_same_text(arg.type_def, "String")) {
                        arg.type_def = "AnsiString";
                    }
                    if (idr_same_text(arg.type_def, "Int64") || idr_same_text(arg.type_def, "Double") ||
                        idr_same_text(arg.type_def, "Comp") || idr_same_text(arg.type_def, "Currency") ||
                        idr_same_text(arg.type_def, "TDateTime")) {
                        arg.size = 8;
                    }
                    if (idr_same_text(arg.type_def, "Extended")) {
                        arg.size = 12;
                    }

                    if (!proc_info->CallKind) {
                        if (aa < 3 && arg.size == 4) {
                            arg.ndx = aa++;
                        } else {
                            arg.ndx = ss;
                            ss += arg.size;
                        }
                    } else {
                        arg.ndx = ss;
                        ss += arg.size;
                    }
                    rec->procInfo()->addArg(arg);
                }
            }
            rec->procInfo()->flags |= PF_KBPROTO;
        }
    }

    kb_.SetUsedProc(proc_idx);
}

void AnalyzeContext::strapVmt(int pos, int const_id, ConstInfo* const_info) {
    if (!const_info || pos < 0) {
        return;
    }

    const Byte* dump = const_info->Dump;
    const Byte* relocs = const_info->Dump + const_info->DumpSz;
    bool match = true;
    for (std::uint32_t n = 0; n < const_info->DumpSz; ++n) {
        if (relocs[n] != 0xFF && code()[pos + n] != dump[n]) {
            match = false;
            break;
        }
    }
    if (!match) {
        return;
    }

    setFlags(cfData, pos - 4, static_cast<int>(const_info->DumpSz + 4));
    (void)const_id;
}

void AnalyzeContext::strapSysProcs() {
    ProcInfo proc_info{};

    const WORD system_id = kb_.GetModuleID("System");
    for (const SysProcEntry& sp : sys_procs_) {
        if (cancelled()) {
            return;
        }
        int idx = kb_.GetProcIdx(system_id, sp.name);
        if (idx == -1) {
            continue;
        }
        idx = kb_.ProcOffsets[idx].NamId;
        if (kb_.IsUsedProc(idx)) {
            continue;
        }
        ProcInfo* p_info = kb_.GetProcInfo(idx, INFO_DUMP | INFO_ARGS, &proc_info);
        if (!p_info) {
            continue;
        }
        if (sp.imp_adr) {
            strapProc(adr2Pos(sp.imp_adr), idx, p_info, false, 6);
        } else {
            const int pos = kb_.ScanCode(code(), flags(), codeSize(), p_info);
            if (pos != -1) {
                strapProc(pos, idx, p_info, true, static_cast<int>(p_info->DumpSz));
            }
        }
    }

    const WORD sysinit_id = kb_.GetModuleID("SysInit");
    for (const SysProcEntry& sp : sys_init_procs_) {
        if (cancelled()) {
            return;
        }
        int idx = kb_.GetProcIdx(sysinit_id, sp.name);
        if (idx == -1) {
            continue;
        }
        idx = kb_.ProcOffsets[idx].NamId;
        if (kb_.IsUsedProc(idx)) {
            continue;
        }
        ProcInfo* p_info = kb_.GetProcInfo(idx, INFO_DUMP | INFO_ARGS, &proc_info);
        if (!p_info) {
            continue;
        }
        const int pos = kb_.ScanCode(code(), flags(), codeSize(), p_info);
        if (pos != -1) {
            strapProc(pos, idx, p_info, true, static_cast<int>(p_info->DumpSz));
        }
    }
}

void AnalyzeContext::strapVMTs() {
    ConstInfo const_info{};
    for (int i = 0; i < static_cast<int>(totalSize()) && !cancelled(); i += 4) {
        InfoRec* rec = getInfoRec(i);
        if (!rec || rec->kind != ikVMT) {
            continue;
        }
        const IdrString const_name = "_DV_" + rec->getName();
        WORD* uses = kb_.GetConstUses(const_name.c_str());
        const int const_idx = kb_.GetConstIdx(uses, const_name.c_str());
        if (const_idx != -1) {
            const int nam_id = kb_.ConstOffsets[const_idx].NamId;
            if (kb_.GetConstInfo(nam_id, INFO_DUMP, &const_info)) {
                strapVmt(i + 4, nam_id, &const_info);
            }
        }
        delete[] uses;
    }
}

}  // namespace analyze
}  // namespace idr
