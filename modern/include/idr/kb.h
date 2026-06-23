#pragma once

// Knowledge base types and API (ported from KnowledgeBase.h, T-030).

#include "idr/platform.h"

#include <cstdint>
#include <cstdio>

namespace idr {

using BYTE = std::uint8_t;
using WORD = std::uint16_t;
using DWORD = std::uint32_t;

struct OffsetsInfo {
    std::uint32_t Offset{};
    std::uint32_t Size{};
    int ModId{};
    int NamId{};
};

struct FixupInfo {
    std::uint8_t type{};
    std::uint32_t ofs{};
    char* name{};
};

#define SCOPE_TMP 32

struct FieldInfo {
    std::uint8_t scope{};
    int offset{};
    int case_id{};
    IdrString name;
    IdrString type;
};

struct PropInfo {
    std::uint8_t scope{};
    int index{};
    int disp_id{};
    IdrString name;
    IdrString type_def;
    IdrString read_name;
    IdrString write_name;
    IdrString stored_name;
};

struct MethodInfo {
    std::uint8_t scope{};
    std::uint8_t method_kind{};
    IdrString prototype;
};

struct ArgInfo {
    std::uint8_t tag{};
    bool reg{};
    int ndx{};
    int size{};
    IdrString name;
    IdrString type_def;
};

struct LocalInfo {
    int ofs{};
    int size{};
    IdrString name;
    IdrString type_def;
};

struct XrefRec {
    char type{};
    std::uint32_t adr{};
    int offset{};
};

#define INFO_DUMP 1
#define INFO_ARGS 2
#define INFO_LOCALS 4
#define INFO_FIELDS 8
#define INFO_PROPS 16
#define INFO_METHODS 32
#define INFO_ABSNAME 64

class ConstInfo {
public:
    ConstInfo();
    ~ConstInfo();

    std::uint16_t ModuleID{};
    IdrString ConstName;
    std::uint8_t Type{};
    IdrString TypeDef;
    IdrString Value;
    std::uint32_t DumpSz{};
    std::uint32_t FixupNum{};
    std::uint8_t* Dump{};
};

#define drArrayDef 0x4C
#define drClassDef 0x46
#define drFileDef 0x4F
#define drFloatDef 0x49
#define drInterfaceDef 0x54
#define drObjVMTDef 0x47
#define drProcTypeDef 0x48
#define drPtrDef 0x45
#define drRangeDef 0x44
#define drRecDef 0x4D
#define drSetDef 0x4A
#define drShortStrDef 0x4B
#define drStringDef 0x52
#define drTextDef 0x50
#define drVariantDef 0x53
#define drAliasDef 0x41

class TypeInfo {
public:
    TypeInfo();
    ~TypeInfo();

    std::uint32_t Size{};
    std::uint16_t ModuleID{};
    IdrString TypeName;
    std::uint8_t Kind{};
    std::uint16_t VMCnt{};
    IdrString Decl;
    std::uint32_t DumpSz{};
    std::uint32_t FixupNum{};
    std::uint8_t* Dump{};
    std::uint16_t FieldsNum{};
    std::uint8_t* Fields{};
    std::uint16_t PropsNum{};
    std::uint8_t* Props{};
    std::uint16_t MethodsNum{};
    std::uint8_t* Methods{};
};

#define VT_VAR 'V'
#define VT_ABSVAR 'A'
#define VT_SPECVAR 'S'
#define VT_THREADVAR 'T'

class VarInfo {
public:
    VarInfo();
    ~VarInfo();

    std::uint16_t ModuleID{};
    IdrString VarName;
    std::uint8_t Type{};
    IdrString TypeDef;
    IdrString AbsName;
};

class ResStrInfo {
public:
    ResStrInfo();
    ~ResStrInfo();

    std::uint16_t ModuleID{};
    IdrString ResStrName;
    IdrString TypeDef;
};

class ProcInfo {
public:
    ProcInfo();
    ~ProcInfo();

    std::uint16_t ModuleID{};
    IdrString ProcName;
    bool Embedded{};
    char DumpType{};
    char MethodKind{};
    std::uint8_t CallKind{};
    int VProc{};
    IdrString TypeDef;
    std::uint32_t DumpSz{};
    std::uint32_t FixupNum{};
    std::uint8_t* Dump{};
    std::uint16_t ArgsNum{};
    std::uint8_t* Args{};
};

#define KB_NO_SECTION 0
#define KB_CONST_SECTION 1
#define KB_TYPE_SECTION 2
#define KB_VAR_SECTION 4
#define KB_RESSTR_SECTION 8
#define KB_PROC_SECTION 16

// Legacy aliases (layout-compatible with original IDR sources).
using OFFSETSINFO = OffsetsInfo;
using MConstInfo = ConstInfo;
using MTypeInfo = TypeInfo;
using MVarInfo = VarInfo;
using MResStrInfo = ResStrInfo;
using MProcInfo = ProcInfo;

class KnowledgeBase {
public:
    KnowledgeBase();
    ~KnowledgeBase();

    bool Open(const char* filename);
    void Close();

    const BYTE* GetKBCachePtr(DWORD Offset, DWORD Size);
    WORD GetModuleID(const char* ModuleName);
    IdrString GetModuleName(WORD ModuleID);
    void GetModuleIdsByProcName(const char* AProcName);
    int GetItemSection(WORD* ModuleIDs, const char* ItemName);
    int GetConstIdx(WORD* ModuleID, const char* ConstName);
    int GetConstIdxs(const char* ConstName, int* ConstIdx);
    int GetTypeIdxByModuleIds(WORD* ModuleIDs, const char* TypeName);
    int GetTypeIdxsByName(const char* TypeName, int* TypeIdx);
    int GetTypeIdxByUID(const char* UID);
    int GetVarIdx(WORD* ModuleIDs, const char* VarName);
    int GetResStrIdx(int from, const char* ResStrContext);
    int GetResStrIdx(WORD ModuleID, const char* ResStrContext);
    int GetResStrIdx(WORD* ModuleIDs, const char* ResStrName);
    int GetProcIdx(WORD ModuleID, const char* ProcName);
    int GetProcIdx(WORD ModuleID, const char* ProcName, BYTE* code);
    int GetProcIdx(WORD* ModuleIDs, const char* ProcName, BYTE* code);
    bool GetProcIdxs(WORD ModuleID, int* FirstProcIdx, int* LastProcIdx);
    bool GetProcIdxs(WORD ModuleID, int* FirstProcIdx, int* LastProcIdx, int* DumpSize);
    ConstInfo* GetConstInfo(int AConstIdx, DWORD AFlags, ConstInfo* cInfo);
    ProcInfo* GetProcInfo(const char* ProcName, DWORD AFlags, ProcInfo* pInfo, int* procIdx);
    ProcInfo* GetProcInfo(int AProcIdx, DWORD AFlags, ProcInfo* pInfo);
    TypeInfo* GetTypeInfo(int ATypeIdx, DWORD AFlags, TypeInfo* tInfo);
    VarInfo* GetVarInfo(int AVarIdx, DWORD AFlags, VarInfo* vInfo);
    ResStrInfo* GetResStrInfo(int AResStrIdx, DWORD AFlags, ResStrInfo* rsInfo);
    int ScanCode(BYTE* code, DWORD* CodeFlags, DWORD CodeSz, ProcInfo* pInfo);
    WORD* GetModuleUses(WORD ModuleID);
    int GetProcUses(const char* ProcName, WORD* uses);
    WORD* GetTypeUses(const char* TypeName);
    WORD* GetConstUses(const char* ConstName);
    IdrString GetProcPrototype(int ProcIdx);
    IdrString GetProcPrototype(ProcInfo* pInfo);
    bool IsUsedProc(int AIdx);
    void SetUsedProc(int AIdx);
    bool GetKBProcInfo(const IdrString& typeName, ProcInfo* procInfo, int* procIdx);
    bool GetKBTypeInfo(const IdrString& typeName, TypeInfo* typeInfo);
    bool GetKBPropertyInfo(const IdrString& className, const IdrString& propName, TypeInfo* typeInfo);
    IdrString IsPropFunction(const IdrString& className, const IdrString& procName);

    std::uint32_t Version{};
    int ModuleCount{};
    OffsetsInfo* ModuleOffsets{};
    WORD* Mods{};
    BYTE* UsedProcs{};
    const OffsetsInfo* ConstOffsets{};
    const OffsetsInfo* TypeOffsets{};
    const OffsetsInfo* VarOffsets{};
    const OffsetsInfo* ResStrOffsets{};
    const OffsetsInfo* ProcOffsets{};

private:
    bool Inited{};
    FILE* Handle{};
    bool CheckKBFile();

    long SectionsOffset{};
    int MaxModuleDataSize{};
    int ConstCount{};
    int MaxConstDataSize{};
    int TypeCount{};
    int MaxTypeDataSize{};
    int VarCount{};
    int MaxVarDataSize{};
    int ResStrCount{};
    int MaxResStrDataSize{};
    int MaxProcDataSize{};
    int ProcCount{};

    BYTE* KBCache{};
    long SizeKBFile{};
    IdrString NameKBFile{};
};

bool MatchCode(BYTE* code, ProcInfo* p_info);

using MKnowledgeBase = KnowledgeBase;

}  // namespace idr
