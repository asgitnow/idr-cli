#include "export/idc_writer.h"

#include <cstdio>

namespace idr {
namespace export_fmt {

void IdcWriter::outputHeaderFull() {
    current_bytes_ += fprintf(idc_f_, "#include <idc.idc>\n");
    current_bytes_ += fprintf(idc_f_, "static clear(from){\n");
    current_bytes_ += fprintf(idc_f_, "auto ea;\n");
    current_bytes_ += fprintf(idc_f_, "ea = from;\n");
    current_bytes_ += fprintf(idc_f_, "while (1){\n");
    current_bytes_ += fprintf(idc_f_, "ea = NextFunction(ea);\n");
    current_bytes_ += fprintf(idc_f_, "if (ea == -1) break;\n");
    current_bytes_ += fprintf(idc_f_, "DelFunction(ea);\n");
    current_bytes_ += fprintf(idc_f_, "MakeNameEx(ea, \"\", 0);}\n");
    current_bytes_ += fprintf(idc_f_, "ea = from;\n");
    current_bytes_ += fprintf(idc_f_, "while (1){\n");
    current_bytes_ += fprintf(idc_f_, "ea = FindExplored(ea, SEARCH_DOWN | SEARCH_NEXT);\n");
    current_bytes_ += fprintf(idc_f_, "if (ea == -1) break;\n");
    current_bytes_ += fprintf(idc_f_, "MakeUnkn(ea, 1);}\n");
    current_bytes_ += fprintf(idc_f_, "}\n");
    current_bytes_ += fprintf(idc_f_, "static main(){\n");
    current_bytes_ += fprintf(idc_f_, "clear(0x%X);\n", codeBase());
}

void IdcWriter::outputHeaderShort() {
    current_bytes_ += fprintf(idc_f_, "#include <idc.idc>\n");
    current_bytes_ += fprintf(idc_f_, "static main(){\n");
}

}  // namespace export_fmt
}  // namespace idr
