#pragma once

#include "idr/analyze.h"
#include "idr/decompile.h"

namespace idr {
namespace decompile {

InfoRec* bridgeGetInfoRec(DWord adr);
int bridgeAdr2Pos(DWord adr);
DWord bridgePos2Adr(int pos);
bool bridgeIsFlagSet(DWord flag, int pos);
void bridgeSetFlag(DWord flag, int pos);
void bridgeClearFlag(DWord flag, int pos);
void bridgeSetFlags(DWord flag, int pos, int num);
bool bridgeIsValidImageAdr(DWord adr);
bool bridgeIsValidCodeAdr(DWord adr);
int bridgeGetProcSize(DWord from_adr);
int bridgeGetNearestUpInstruction(int pos);
int bridgeIsTryBegin(DWord from_adr, DWord* end_adr);
int bridgeIsTryBegin0(DWord from_adr, DWord* end_adr);
MethodRec* bridgeGetMethodInfo(DWord class_adr, char kind, int method_ofs);
InfoRec* bridgeAddToBSSInfos(DWord adr, const IdrString& name, const IdrString& type_name);
void bridgeAddPicode(int pos, Byte op, const IdrString& name, int ofs);
bool bridgeManualInput(const IdrString& caption, const IdrString& prompt, IdrString& value);

int bridgeGetReg32Idx(int idx);
bool bridgeIsSameRegister(int idx1, int idx2);
int bridgeBranchGetPrevInstructionType(DWord from_adr, DWord* jmp_adr, LoopInfo* loop_info);

}  // namespace decompile
}  // namespace idr
