#include "export/idc_writer.h"

#include <core/log.h>

#include <cstdio>

namespace idr {
namespace export_fmt {

namespace {

int nameIndexImpl(const std::vector<IdrString>& names, const IdrString& name) {
    for (std::size_t i = 0; i < names.size(); ++i) {
        if (names[i] == name) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

}  // namespace

int IdcWriter::nameIndex(const IdrString& name) const {
    return nameIndexImpl(names_, name);
}

RepNameInfo* IdcWriter::getNameInfo(int idx) {
    for (RepNameInfo& info : repeated_) {
        if (info.index == idx) {
            return &info;
        }
    }
    return nullptr;
}

bool writeIdc(analyze::AnalyzeContext& ctx, const std::string& path, int split_size,
              std::size_t max_output_bytes) {
    FILE* idc_f = std::fopen(path.c_str(), "wt");
    if (!idc_f) {
        return false;
    }

    const std::string template_path = path;
    (void)template_path;
    (void)split_size;
    IdcWriter gen(ctx, idc_f, split_size, max_output_bytes);
    gen.outputHeaderFull();

    const int total = static_cast<int>(ctx.totalSize());
    for (int pos = 0; pos < total; ++pos) {
        if (gen.overOutputLimit()) {
            break;
        }

        InfoRec* rec_n = ctx.getInfoRec(pos);
        if (!rec_n) {
            continue;
        }

        const Byte kind = rec_n->kind;

        if (ctx.isFlagSet(cfRTTI, pos)) {
            const UnitRec* unit = findUnit(ctx, ctx.pos2Adr(pos));
            if (!unit) {
                continue;
            }
            if (unit->names.size() == 1) {
                gen.unit_name_ = unit->names[0];
            } else {
                gen.unit_name_ = ".Unit" + std::to_string(unit->iniOrder);
            }

            switch (kind) {
                case ikInteger:
                    gen.outputRTTIInteger(kind, pos);
                    break;
                case ikChar:
                    gen.outputRTTIChar(kind, pos);
                    break;
                case ikEnumeration:
                    gen.outputRTTIEnumeration(kind, pos, ctx.pos2Adr(pos));
                    break;
                case ikFloat:
                    gen.outputRTTIFloat(kind, pos);
                    break;
                case ikString:
                    gen.outputRTTIString(kind, pos);
                    break;
                case ikSet:
                    gen.outputRTTISet(kind, pos);
                    break;
                case ikClass:
                    gen.outputRTTIClass(kind, pos);
                    break;
                case ikMethod:
                    gen.outputRTTIMethod(kind, pos);
                    break;
                case ikWChar:
                    gen.outputRTTIWChar(kind, pos);
                    break;
                case ikLString:
                    gen.outputRTTILString(kind, pos);
                    break;
                case ikWString:
                    gen.outputRTTIWString(kind, pos);
                    break;
                case ikVariant:
                    gen.outputRTTIVariant(kind, pos);
                    break;
                case ikArray:
                    gen.outputRTTIArray(kind, pos);
                    break;
                case ikRecord:
                    gen.outputRTTIRecord(kind, pos);
                    break;
                case ikInterface:
                    gen.outputRTTIInterface(kind, pos);
                    break;
                case ikInt64:
                    gen.outputRTTIInt64(kind, pos);
                    break;
                case ikDynArray:
                    gen.outputRTTIDynArray(kind, pos);
                    break;
                case ikUString:
                    gen.outputRTTIUString(kind, pos);
                    break;
                case ikClassRef:
                    gen.outputRTTIClassRef(kind, pos);
                    break;
                case ikPointer:
                    gen.outputRTTIPointer(kind, pos);
                    break;
                case ikProcedure:
                    gen.outputRTTIProcedure(kind, pos);
                    break;
                default:
                    break;
            }
            continue;
        }

        if (kind == ikVMT) {
            gen.outputVMT(pos, rec_n);
            continue;
        }
        if (kind == ikString) {
            gen.makeShortString(pos);
            continue;
        }
        if (kind == ikLString) {
            gen.makeLString(pos);
            continue;
        }
        if (kind == ikWString) {
            gen.makeWString(pos);
            continue;
        }
        if (kind == ikUString) {
            gen.makeUString(pos);
            continue;
        }
        if (kind == ikCString) {
            gen.makeCString(pos);
            continue;
        }
        if (kind == ikResString) {
            gen.outputResString(pos, rec_n);
            continue;
        }
        if (kind == ikGUID) {
            gen.makeArray(pos, 16);
            continue;
        }
        if (kind == ikData) {
            gen.outputData(pos, rec_n);
            continue;
        }
        if (ctx.isFlagSet(cfProcStart, pos)) {
            pos += gen.outputProc(pos, rec_n, ctx.isFlagSet(cfImport, pos));
        }
    }

    std::fprintf(idc_f, "}");
    std::fclose(idc_f);
    return true;
}

}  // namespace export_fmt
}  // namespace idr
