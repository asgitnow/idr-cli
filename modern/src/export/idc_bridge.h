#pragma once

#include "idr/analyze.h"
#include "idr/platform.h"

namespace idr {
namespace export_fmt {

bool sameTextIgnoreCase(const IdrString& a, const IdrString& b);
bool isValidDelphiName(int len, int pos, const Byte* code);
IdrString transformStringForIdc(const char* str, int len);

const UnitRec* findUnit(const analyze::AnalyzeContext& ctx, DWord adr);
IdrString unitNameForAdr(const analyze::AnalyzeContext& ctx, DWord adr);

DWord getStopAt(const analyze::AnalyzeContext& ctx, DWord vmt_adr);

}  // namespace export_fmt
}  // namespace idr
