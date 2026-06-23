#pragma once

#include "idr/analyze.h"

namespace idr {
namespace analyze {

// Procedure sizing / naming helpers (free functions; not AnalyzeContext members).
int queryProcSize(AnalyzeContext& ctx, DWord from_adr);
int queryEstimateProcSize(AnalyzeContext& ctx, DWord from_adr);
IdrString queryClsName(const AnalyzeContext& ctx, DWord adr);
IdrString queryTypeName(const AnalyzeContext& ctx, DWord type_adr);
int queryClassSize(const AnalyzeContext& ctx, DWord class_adr);
DWord queryParentAdr(const AnalyzeContext& ctx, DWord vmt_adr);
DWord queryStopAt(const AnalyzeContext& ctx, DWord class_vmt);
DWord queryVmtSlotStopAt(const AnalyzeContext& ctx, DWord vmt_adr);

bool queryStrapCheck(AnalyzeContext& ctx, int pos, ProcInfo* proc_info);

int queryIsTryBegin(AnalyzeContext& ctx, DWord from_adr, DWord* end_adr);
int queryIsTryBegin0(AnalyzeContext& ctx, DWord from_adr, DWord* end_adr);
int queryNearestUpInstruction(AnalyzeContext& ctx, int pos);
int queryNearestUpPrefixFs(AnalyzeContext& ctx, int pos);
int queryNearestDownInstruction(AnalyzeContext& ctx, int from_pos, const char* instruction);
int queryNearestUpInstruction1(AnalyzeContext& ctx, int from_pos, int to_pos, const char* instruction);
int queryNearestUpInstruction2(AnalyzeContext& ctx, int from_pos, int to_pos, const char* inst1,
                                 const char* inst2);

MethodRec* queryMethodInfo(AnalyzeContext& ctx, DWord class_adr, char kind, int method_ofs);

}  // namespace analyze
}  // namespace idr
