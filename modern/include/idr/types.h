#pragma once

// Extracted from Main.h (T-010). VCL-free type definitions for idr-modern.
// String-bearing legacy structs use std::string; UnitRec::names uses std::vector.

#include <cstdint>
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#ifndef WM_USER
#define WM_USER 0x0400
#endif
#endif

namespace idr {

using Byte = std::uint8_t;
using Word = std::uint16_t;
using DWord = std::uint32_t;

}  // namespace idr

#ifdef _WIN32
#include <windows.h>
#else
#ifndef WM_USER
#define WM_USER 0x0400
#endif

using BYTE = idr::Byte;
using WORD = idr::Word;
using DWORD = idr::DWord;
#endif

#define USER_KNOWLEDGEBASE      0x80000000
#define SOURCE_LIBRARY          0x40000000
#define WM_UPDANALYSISSTATUS    WM_USER + 100
#define WM_DFMCLOSED            WM_USER + 101
#define DELHPI_VERSION_AUTO     0

// Internal unit types
#define drStop              0
#define drStop_a            0x61    //'a' - Last Tag in all files
#define drStop1             0x63    //'c'
#define drUnit              0x64    //'d'
#define drUnit1             0x65    //'e' - in implementation
#define drImpType           0x66    //'f'
#define drImpVal            0x67    //'g'
#define drDLL               0x68    //'h'
#define drExport            0x69    //'i'
#define drEmbeddedProcStart 0x6A    //'j'
#define drEmbeddedProcEnd   0x6B    //'k'
#define drCBlock            0x6C    //'l'
#define drFixUp             0x6D    //'m'
#define drImpTypeDef        0x6E    //'n' - import of type definition by "A = type B"
#define drUnit2             0x6F    //'o' - ??? for D2010
#define drSrc               0x70    //'p'
#define drObj               0x71    //'q'
#define drRes               0x72    //'r'
#define drAsm               0x73    //'s' - Found in D5 Debug versions
#define drStop2             0x9F    //'_'
#define drConst             0x25    //'%'
#define drResStr            0x32    //'2'
#define drType              0x2A    //'*'
#define drTypeP             0x26    //'&'
#define drProc              0x28    //'('
#define drSysProc           0x29    //')'
#define drVoid              0x40    //'@'
#define drVar               0x20    //' '
#define drThreadVar         0x31    //'1'
#define drVarC              0x27    //'''
#define drBoolRangeDef      0x41    //'A'
#define drChRangeDef        0x42    //'B'
#define drEnumDef           0x43    //'C'
#define drRangeDef          0x44    //'D'
#define drPtrDef            0x45    //'E'
#define drClassDef          0x46    //'F'
#define drObjVMTDef         0x47    //'G'
#define drProcTypeDef       0x48    //'H'
#define drFloatDef          0x49    //'I'
#define drSetDef            0x4A    //'J'
#define drShortStrDef       0x4B    //'K'
#define drArrayDef          0x4C    //'L'
#define drRecDef            0x4D    //'M'
#define drObjDef            0x4E    //'N'
#define drFileDef           0x4F    //'O'
#define drTextDef           0x50    //'P'
#define drWCharRangeDef     0x51    //'Q' - WideChar
#define drStringDef         0x52    //'R'
#define drVariantDef        0x53    //'S'
#define drInterfaceDef      0x54    //'T'
#define drWideStrDef        0x55    //'U'
#define drWideRangeDef      0x56    //'V'

struct SegmentInfo {
    idr::DWord Start{};
    idr::DWord Size{};
    idr::DWord Flags{};
    std::string Name;
};
using PSegmentInfo = SegmentInfo*;

struct CaseInfo {
    int caseno{};
    int count{};
};
using PCaseInfo = CaseInfo*;

#define cfUndef         0x00000000
#define cfCode          0x00000001
#define cfData          0x00000002
#define cfImport        0x00000004
#define cfCall          0x00000008
#define cfProcStart     0x00000010
#define cfProcEnd       0x00000020
#define cfRTTI          0x00000040
#define cfEmbedded      0x00000080  // Calls in range of one proc (for ex. calls in FormatBuf)
#define cfPass0         0x00000100  // Initial Analyze was done
#define cfFrame         0x00000200
#define cfSwitch        0x00000400
#define cfPass1         0x00000800  // Analyze1 was done
#define cfETable        0x00001000  // Exception Table
#define cfPush          0x00002000
#define cfDSkip         0x00004000  // For Decompiler
#define cfPop           0x00008000
#define cfSetA          0x00010000  // eax setting
#define cfSetD          0x00020000  // edx setting
#define cfSetC          0x00040000  // ecx setting
#define cfBracket       0x00080000  // Bracket (ariphmetic operation)
#define cfPass2         0x00100000  // Analyze2 was done
#define cfExport        0x00200000
#define cfPass          0x00400000  // Pass Flag (for AnalyzeArguments and Decompiler)
#define cfLoc           0x00800000  // Loc_ position
#define cfTry           0x01000000
#define cfFinally       0x02000000
#define cfExcept        0x04000000
#define cfLoop          0x08000000
#define cfFinallyExit   0x10000000  // Exit section (from try...finally construction)
#define cfVTable        0x20000000  // Flags for Interface entries (to mark start end finish of VTables)
#define cfSkip          0x40000000
#define cfInstruction   0x80000000  // Instruction begin

struct FuncListRec {
    std::string name;
    DWORD codeOfs{};
    int codeLen{};
};
using PFuncListRec = FuncListRec*;

struct UnitRec {
    bool trivial{};             // Trivial unit
    bool trivialIni{};          // Initialization procedure is trivial
    bool trivialFin{};          // Finalization procedure is trivial
    bool kb{};                  // Unit is in knowledge base
    int fromAdr{};              // From Address
    int toAdr{};                // To Address
    int finadr{};               // Finalization procedure address
    int finSize{};              // Finalization procedure size
    int iniadr{};               // Initialization procedure address
    int iniSize{};              // Initialization procedure size
    float matchedPercent{};     // Matching procent of code in unit
    int iniOrder{};             // Initialization procs order
    std::vector<std::string> names;  // Possible names list (was TStringList*)
};
using PUnitRec = UnitRec*;

struct TypeRec {
    idr::Byte kind{};
    idr::DWord adr{};
    std::string name;
};
using PTypeRec = TypeRec*;

struct VmtListRec {
    int height{};
    DWORD vmtAdr{};
    std::string vmtName;
};
using PVmtListRec = VmtListRec*;

// Delphi2
// (tkUnknown, tkInteger, tkChar, tkEnumeration, tkFloat, tkString, tkSet,
// tkClass, tkMethod, tkWChar, tkLString, tkLWString, tkVariant)

#define ikUnknown       0x00    // UserDefined!
#define ikInteger       0x01
#define ikChar          0x02
#define ikEnumeration   0x03
#define ikFloat         0x04
#define ikString        0x05   // ShortString
#define ikSet           0x06
#define ikClass         0x07
#define ikMethod        0x08
#define ikWChar         0x09
#define ikLString       0x0A   // String, AnsiString
#define ikWString       0x0B   // WideString
#define ikVariant       0x0C
#define ikArray         0x0D
#define ikRecord        0x0E
#define ikInterface     0x0F
#define ikInt64         0x10
#define ikDynArray      0x11
// >=2009
#define ikUString       0x12    // UnicodeString
// >=2010
#define ikClassRef      0x13
#define ikPointer       0x14
#define ikProcedure     0x15

// Additional types
#define ikCString       0x20    // PChar, PAnsiChar
#define ikWCString      0x21    // PWideChar

#define ikResString     0x22
#define ikVMT           0x23    // VMT
#define ikGUID          0x24
#define ikRefine        0x25    // Code, but what - procedure or function?
#define ikConstructor   0x26
#define ikDestructor    0x27
#define ikProc          0x28
#define ikFunc          0x29

#define ikLoc           0x2A
#define ikData          0x2B
#define ikDataLink      0x2C    // Link to variable from other module
#define ikExceptName    0x2D
#define ikExceptHandler 0x2E
#define ikExceptCase    0x2F
#define ikSwitch        0x30
#define ikCase          0x31
#define ikFixup         0x32    // Fixup (for example, TlsLast)
#define ikThreadVar     0x33
#define ikTry           0x34    // !!!Deleted - old format!!!

enum NameVersion { nvPrimary, nvAfterScan, nvByUser };

// XRef Type
#define XREF_UNKNOWN    0x20    // Black
#define XREF_CALL       1       // Blue
#define XREF_JUMP       2       // Green
#define XREF_CONST      3       // Light red

struct ExportNameRec {
    std::string name;
    DWORD address{};
    WORD ord{};
};
using PExportNameRec = ExportNameRec*;

struct ImportNameRec {
    std::string module;
    std::string name;
    DWORD address{};
};
using PImportNameRec = ImportNameRec*;

enum OrdType { OtSByte, OtUByte, OtSWord, OtUWord, OtSLong, OtULong };

enum FloatType { FtSingle, FtDouble, FtExtended, FtComp, FtCurr };

enum MethodKind {
    MkProcedure,
    MkFunction,
    MkConstructor,
    MkDestructor,
    MkClassProcedure,
    MkClassFunction
};

#define PfVar       0x1
#define PfConst     0x2
#define PfArray     0x4
#define PfAddress   0x8
#define PfReference 0x10
#define PfOut       0x20

enum IntfFlag { IfHasGuid, IfDispInterface, IfDispatch };

// Proc navigation history record
struct PROCHISTORYREC {
    DWORD adr{};        // Procedure Address
    int itemIdx{};      // Selected Item Index
    int xrefIdx{};      // Selected Xref Index
    int topIdx{};       // TopIndex of ListBox
};
using PPROCHISTORYREC = PROCHISTORYREC*;

// Information about registry
struct RINFO {
    BYTE result{};  // 0 - nothing, 1 - type was set, 2 - type mismatch
    char source{};  // 0 - not defined; 'L' - local var; 'A' - argument; 'M' - memory; 'I' - immediate
    DWORD value{};
    std::string type;
};
using PRINFO = RINFO*;

struct SysProcInfo {
    char* name{};
    DWORD impAdr{};
};

// Common
#define MAXLEN                  100
#define MAXLINE                 1024
#define MAXNAME                 1024
#define MAXSTRBUFFER            10000
#define MAXBINTEMPLATE          1000
#define MAX_DISASSEMBLE         250000
#define MAX_ITEMS               0x10000    // Max items number for read-write
#define HISTORY_CHUNK_LENGTH    256

// Search
#define SEARCH_UNITS            0
#define SEARCH_UNITITEMS        1
#define SEARCH_RTTIS            2
#define SEARCH_CLASSVIEWER      3
#define SEARCH_STRINGS          4
#define SEARCH_FORMS            5
#define SEARCH_CODEVIEWER       6
#define SEARCH_NAMES            7
#define SEARCH_SOURCEVIEWER     8
