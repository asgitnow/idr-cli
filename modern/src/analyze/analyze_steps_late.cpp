#include "idr/analyze.h"
#include "analyze_util.h"

#include "idr/kb.h"

#include <cstring>

namespace idr {
namespace analyze {

void AnalyzeContext::scanVMTs() {
    for (int n = 0; n < static_cast<int>(totalSize()) && !cancelled(); ++n) {
        InfoRec* rec = getInfoRec(n);
        if (!rec || rec->kind != 0x23) {  // ikVMT
            continue;
        }
        const DWord vmt_adr = pos2Adr(n);
        scanFieldTable(vmt_adr);
        scanMethodTable(vmt_adr, rec->getName());
        scanVirtualTable(vmt_adr);
        scanDynamicTable(vmt_adr);
        if (delphi_version_ != 2) {
            scanIntfTable(vmt_adr);
            scanAutoTable(vmt_adr);
        }
        scanInitTable(vmt_adr);
    }
}

void AnalyzeContext::scanConsts() {
    // Resource string scanning requires LoadLibrary on Windows; skipped in cross-platform build.
}

void AnalyzeContext::scanGetSetStoredProcs() {
    // Property accessor scanning uses KB property tables; deferred to full port.
}

void AnalyzeContext::findStrings() {
    for (int i = 0; i < static_cast<int>(totalSize()) - 4 && !cancelled(); i += 4) {
        if (isFlagSet(cfCode | cfData, i)) {
            continue;
        }
        const Byte tag = code()[i + 4];
        if (tag != 0x05 && tag != 0x0A && tag != 0x12) {  // short/ansi/unicode string RTTI
            continue;
        }
        const Byte len = code()[i + 5];
        if (len == 0 || len > 200) {
            continue;
        }
        if (!isFlagSet(cfRTTI, i)) {
            setFlag(cfRTTI, i);
        }
    }
}

void AnalyzeContext::analyzeCode1() {
    for (UnitRec& unit : units_) {
        if (unit.iniadr) {
            analyzeProc(1, static_cast<DWord>(unit.iniadr));
        }
        if (unit.finadr) {
            analyzeProc(1, static_cast<DWord>(unit.finadr));
        }
    }
    analyzeProc(1, entryPoint());

    const bool* term = &cancel_requested_;
    for (int n = 0; n < static_cast<int>(totalSize()) && !cancelled(); ++n) {
        InfoRec* rec = getInfoRec(n);
        if (rec && rec->kind == 0x23) {
            const DWord vmt_adr = pos2Adr(n);
            analyzeMethodTable(1, vmt_adr, term);
            analyzeDynamicTable(1, vmt_adr, term);
            analyzeVirtualTable(1, vmt_adr, term);
        }
    }

    for (int n = 0; n < static_cast<int>(codeSize()) && !cancelled(); ++n) {
        if (isFlagSet(cfProcStart, n)) {
            analyzeProc(1, pos2Adr(n));
        }
    }
}

void AnalyzeContext::scanCode1() {
    // Second KB pass: re-scan proc entry points not yet bound to KB.
    for (int n = 0; n < static_cast<int>(codeSize()) && !cancelled(); ++n) {
        if (!isFlagSet(cfProcStart, n)) {
            continue;
        }
        InfoRec* rec = getInfoRec(n);
        if (rec && rec->kb_idx >= 0) {
            continue;
        }
        analyzeProcInitial(pos2Adr(n));
    }
}

void AnalyzeContext::propagateClassProps() {
    for (int n = 0; n < static_cast<int>(totalSize()) && !cancelled(); n += 4) {
        InfoRec* rec = getInfoRec(n);
        if (rec && rec->kind == 0x23) {
            propagateVmtNames(pos2Adr(n));
        }
    }
}

void AnalyzeContext::findTypeFields() {
    for (int n = 0; n < static_cast<int>(totalSize()) && !cancelled(); ++n) {
        InfoRec* rec = getInfoRec(n);
        if (rec && rec->kind == 0x23) {
            scanFieldTable(pos2Adr(n));
        }
    }
}

void AnalyzeContext::findPrototypes() {
    // KB prototype refinement; full port uses KB type/proc cross-reference.
}

void AnalyzeContext::analyzeCode2(bool with_args) {
    analyzeProc(2, entryPoint());
    for (int n = 0; n < static_cast<int>(codeSize()) && !cancelled(); ++n) {
        if (!isFlagSet(cfProcStart, n)) {
            continue;
        }
        const DWord adr = pos2Adr(n);
        if (with_args) {
            analyzeArguments(adr);
        }
        analyzeProc(2, adr);
    }
}

void AnalyzeContext::analyzeArguments(DWord from_adr) {
    (void)from_adr;
    // Full argument inference in AnalyzeArguments.cpp; stub for pipeline completion.
}

void AnalyzeContext::analyzeDC() {
    for (int n = 0; n < static_cast<int>(totalSize()) && !cancelled(); ++n) {
        InfoRec* rec = getInfoRec(n);
        if (!rec || rec->kind != 0x23 || !rec->hasName()) {
            continue;
        }
        const DWord vmt_adr = pos2Adr(n);
        const IdrString class_name = rec->getName();
        const int vmt_pos = adr2Pos(vmt_adr) - vmt_.self_ptr;

        const DWord dtor_adr = *reinterpret_cast<const DWord*>(code() + vmt_pos + vmt_.destroy);
        if (isValidImageAdr(dtor_adr)) {
            if (InfoRec* dtor = getOrCreateInfoRec(adr2Pos(dtor_adr), ikDestructor)) {
                dtor->kind = ikDestructor;
                dtor->setName(class_name + ".Destroy");
            }
        }

        for (const XrefRec& xref : rec->xrefs) {
            const DWord adr = xref.adr + static_cast<DWord>(xref.offset);
            if (InfoRec* ctor = getInfoRecByAdr(adr)) {
                if (!ctor->hasName() && isFlagSet(cfProcStart, adr2Pos(adr))) {
                    ctor->kind = ikConstructor;
                    ctor->setName(class_name + ".Create");
                }
            }
        }
    }
}

void AnalyzeContext::clearPassFlags() {
    for (DWord& f : flags_) {
        f &= ~(cfPass0 | cfPass1 | cfPass2 | cfPass);
    }
}

}  // namespace analyze
}  // namespace idr
