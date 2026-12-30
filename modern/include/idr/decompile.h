#pragma once

// Decompiler core structures (Phase 7: T-070..T-073).
// Ported from Decompiler.h — VCL-free; uses IdrString / STL containers.

#include "idr/analyze.h"
#include "idr/disasm.h"
#include "idr/info.h"
#include "idr/platform.h"
#include "idr/types.h"

#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace idr {
namespace decompile {

// Precedence of operations
constexpr std::uint8_t kPrecAtom = 24;
constexpr std::uint8_t kPrecUnary = 16;
constexpr std::uint8_t kPrecMult = 15;
constexpr std::uint8_t kPrecAdd = 14;
constexpr std::uint8_t kPrecNot = 6;
constexpr std::uint8_t kPrecCmp = 9;
constexpr std::uint8_t kPrecNone = 0;

constexpr int kTabSize = 2;

constexpr std::uint32_t kIfArg = 1;
constexpr std::uint32_t kIfVar = 2;
constexpr std::uint32_t kIfStackPtr = 4;
constexpr std::uint32_t kIfCallResult = 8;
constexpr std::uint32_t kIfVmtAdr = 16;
constexpr std::uint32_t kIfCycleVar = 32;
constexpr std::uint32_t kIfField = 64;
constexpr std::uint32_t kIfArrayPtr = 128;
constexpr std::uint32_t kIfIntVal = 256;
constexpr std::uint32_t kIfInterface = 512;
constexpr std::uint32_t kIfExternVar = 1024;
constexpr std::uint32_t kIfRecordFofs = 2048;

constexpr std::uint32_t kCfConstructor = 1;
constexpr std::uint32_t kCfDestructor = 2;
constexpr std::uint32_t kCfFinally = 4;
constexpr std::uint32_t kCfExcept = 8;
constexpr std::uint32_t kCfLoop = 16;
constexpr std::uint32_t kCfBjl = 32;
constexpr std::uint32_t kCfElse = 64;

constexpr int kCmpFailed = 0;
constexpr int kCmpBranch = 1;
constexpr int kCmpSet = 2;

constexpr int kMaxSeqNum = 1024;

constexpr int kBjlUsed = -1;
constexpr int kBjlEmpty = 0;
constexpr int kBjlBranch = 1;
constexpr int kBjlJump = 2;
constexpr int kBjlLoc = 3;
constexpr int kBjlSkipBranch = 4;

struct BjlInfo {
    char state{};  // 'U'/'B'/'J'/'@'/'R'/'S'
    int bcnt{};
    DWord address{};
    IdrString d_expr;
    IdrString i_expr;
    IdrString result;
};

struct BjlEntry {
    bool branch{};
    bool loc{};
    int type{};
    int address{};
    int idx{};
};

struct CmpItem {
    IdrString L;
    char O{};
    IdrString R;
};

struct DecompileItem {
    std::uint8_t precedence{kPrecAtom};
    int size{};
    int offset{};
    DWord int_value{};
    DWord flags{};
    IdrString value;
    IdrString value1;
    IdrString type;
    IdrString name;
};

using Regs = DecompileItem[8];

struct What {
    IdrString value;
    IdrString name;
};

constexpr std::uint8_t kItUnk = 0;
constexpr std::uint8_t kItReg = 1;
constexpr std::uint8_t kItLvar = 2;
constexpr std::uint8_t kItGvar = 3;

struct IdxInfo {
    std::uint8_t idx_type{};
    int idx_value{};
    IdrString idx_str;
};

struct ForInfo {
    bool no_var{};
    bool down{};
    int stop_adr{};
    IdrString from;
    IdrString to;
    IdxInfo var_info;
    IdxInfo cnt_info;
};

struct WhileInfo {
    bool no_condition{};
};

struct LoopInfo {
    std::uint8_t kind{};  // 'F'/'W'/'T'/'R'
    DWord cont_adr{};
    DWord break_adr{};
    DWord last_adr{};
    std::unique_ptr<ForInfo> for_info;
    std::unique_ptr<WhileInfo> while_info;
};

struct DecompileContext {
    DWord adr{};
    Regs gregs;
    Regs fregs;
    Regs fregsd;
};

class StringList {
public:
    int count() const { return static_cast<int>(items_.size()); }
    void add(const IdrString& s) { items_.push_back(s); }
    void clear() { items_.clear(); }
    IdrString& operator[](int i) { return items_[static_cast<std::size_t>(i)]; }
    const IdrString& operator[](int i) const { return items_[static_cast<std::size_t>(i)]; }
    IdrString& strings(int i) { return items_[static_cast<std::size_t>(i)]; }
    const std::vector<IdrString>& items() const { return items_; }

private:
    std::vector<IdrString> items_;
};

class Namer {
public:
    IdrString makeName(const IdrString& pattern);

private:
    int max_idx_{-1};
    std::vector<IdrString> names_;
};

struct CaseTreeNode {
    CaseTreeNode* l_node{};
    CaseTreeNode* r_node{};
    DWord z_proc{};
    int from_val{};
    int to_val{};
};

class DecompileSession;

class DecompileEnv {
public:
    DecompileEnv(DecompileSession& session, DWord start_adr, int size, InfoRec* rec);
    ~DecompileEnv();

    DecompileEnv(const DecompileEnv&) = delete;
    DecompileEnv& operator=(const DecompileEnv&) = delete;

    IdrString getFieldName(const InfoFieldInfo* f_info);
    IdrString getArgName(const ArgInfo* arg_info);
    IdrString getGvarName(DWord adr);
    IdrString getLvarName(int ofs, const IdrString& type);
    void assignItem(DecompileItem* dst, const DecompileItem* src);
    void addToBody(const IdrString& src);
    void addToBody(const StringList* src);
    bool isExitAtBodyEnd() const;

    void outputSourceCodeLine(const IdrString& line);
    void outputSourceCode();
    void decompileProc();

    bool getBjlRange(DWord from_adr, DWord* body_beg_adr, DWord* body_end_adr, DWord* jmp_adr,
                     LoopInfo* loop_info);
    void createBjlSequence(DWord from_adr, DWord body_beg_adr, DWord body_end_adr);
    void updateBjlList();
    void bjlAnalyze();
    bool bjlGetIdx(int* idx, int from, int num);
    bool bjlCheckPattern1(const char* t, int from);
    bool bjlCheckPattern2(const char* t, int from);
    int bjlFindLabel(int address, int* no);
    void bjlSeqSetStateU(int* idx, int num);
    void bjlListSetUsed(int from, int num);
    char exprGetOperation(const IdrString& s);
    void exprMerge(IdrString& dst, const IdrString& src, char op);
    IdrString printBjl();
    DecompileContext* getContext(DWord adr);
    void saveContext(DWord adr);
    void restoreContext(DWord adr);

    DecompileSession& session() { return session_; }
    const DecompileSession& session() const { return session_; }

    IdrString proc_name;
    DWord start_adr{};
    int size{};
    int indent{};
    bool alarm{};
    bool bp_based{};
    int loc_base{};
    DWord stack_size{};
    std::unique_ptr<DecompileItem[]> stack;
    DWord err_adr{};
    IdrString last_res_string;
    StringList body;
    DecompileItem reg_info[8]{};
    DecompileItem f_stack[8]{};
    std::unique_ptr<Namer> namer;
    int bjl_num{};
    int bjl_max_bcnt{};
    std::vector<std::unique_ptr<DecompileContext>> saved_context;
    std::vector<BjlInfo> bjl_seq;
    std::vector<BjlEntry> bjl_list;
    std::vector<std::unique_ptr<CmpItem>> cmp_stack;
    bool embedded{};
    StringList embedded_list;

private:
    DecompileSession& session_;
};

class Decompiler {
public:
    explicit Decompiler(DecompileEnv* env);
    ~Decompiler();

    Decompiler(const Decompiler&) = delete;
    Decompiler& operator=(const Decompiler&) = delete;

    bool checkPrototype(InfoRec* rec);
    void clearStop(DWord adr);
    DWord decompile(DWord from_adr, DWord flags, LoopInfo* loop_info);
    DWord decompileCaseEnum(DWord from_adr, int n, LoopInfo* loop_info);
    DWord decompileGeneralCase(DWord from_adr, DWord mark_adr, LoopInfo* loop_info, int n);
    DWord decompileTry(DWord from_adr, DWord flags, LoopInfo* loop_info);
    DecompileItem* fGet(int idx);
    DecompileItem* fPop();
    void fPush(DecompileItem* val);
    void fSet(int idx, DecompileItem* val);
    void fXch(int idx1, int idx2);
    int getArrayFieldOffset(const IdrString& type_name, int from_ofs, int scale, IdrString& name,
                            IdrString& type);
    int getCmpInfo(DWord from_adr);
    IdrString getCycleFrom();
    void getCycleIdx(IdxInfo* idx_info, disasm::DisInfo* dis_info);
    IdrString getCycleTo();
    void getFloatItemFromStack(int esp, DecompileItem* dst, int float_type);
    void getInt64ItemFromStack(int esp, DecompileItem* dst);
    IdrString getStringArgument(DecompileItem* item);
    LoopInfo* getLoopInfo(int from_adr);
    void getMemItem(int cur_adr, DecompileItem* dst, Byte op);
    void getRegItem(int idx, DecompileItem* dst);
    IdrString getRegType(int idx);
    IdrString getSysCallAlias(const IdrString& name);
    bool init(DWord from_adr);
    void initFlags();
    void markCaseEnum(DWord from_adr);
    void markGeneralCase(DWord from_adr);
    DecompileItem* pop();
    void push(DecompileItem* item);
    void setStackPointers(Decompiler* src);
    void setDeFlags(Byte* src);
    void setRegItem(int idx, DecompileItem* val);
    void setStop(DWord adr);
    bool simulateCall(DWord cur_adr, DWord call_adr, int instr_len, MethodRec* rec_m, DWord class_adr);
    void simulateFloatInstruction(DWord cur_adr);
    void simulateFormatCall();
    void simulateInherited(DWord proc_adr);
    void simulateInstr1(DWord cur_adr, Byte op);
    void simulateInstr2(DWord cur_adr, Byte op);
    void simulateInstr2RegImm(DWord cur_adr, Byte op);
    void simulateInstr2RegMem(DWord cur_adr, Byte op);
    void simulateInstr2RegReg(DWord cur_adr, Byte op);
    void simulateInstr2MemImm(DWord cur_adr, Byte op);
    void simulateInstr2MemReg(DWord cur_adr, Byte op);
    void simulateInstr3(DWord cur_adr, Byte op);
    void simulatePop(DWord cur_adr);
    void simulatePush(DWord cur_adr, bool show_comment);
    bool simulateSysCall(const IdrString& name, DWord proc_adr, int instr_len);
    int analyzeConditions(int br_type, DWord cur_adr, DWord s_adr, DWord j_adr, LoopInfo* loop_info,
                          bool b_float);

    DecompileEnv* env() { return env_; }

    bool was_ret{};
    char cmp_op{};
    DWord cmp_adr{};
    int esp_{};
    int top_{};
    disasm::DisInfo dis_info{};
    CmpItem cmp_info{};
    Byte* de_flags{};
    DecompileItem* stack{};

private:
    DecompileEnv* env_{};
    std::vector<Byte> owned_de_flags_;
};

class DecompileSession {
public:
    explicit DecompileSession(analyze::AnalyzeContext& ctx);

    analyze::AnalyzeContext& analyze() { return ctx_; }
    const analyze::AnalyzeContext& analyze() const { return ctx_; }

    DWord curProcAdr() const { return cur_proc_adr_; }
    void setCurProcAdr(DWord adr) { cur_proc_adr_ = adr; }

    static DecompileSession* current();
    static void setCurrent(DecompileSession* s);

    std::vector<IdrString> decompileProc(DWord start_adr, int size = 0);
    std::vector<IdrString> decompileProc(DWord start_adr, InfoRec* rec);

private:
    analyze::AnalyzeContext& ctx_;
    DWord cur_proc_adr_{};
    static thread_local DecompileSession* current_;
};

// String / Delphi-compat helpers for ported code
char dstrAt(const IdrString& s, int one_based);
int dstrPos(const IdrString& s, const char* sub);
bool sameText(const IdrString& a, const IdrString& b);
IdrString ansiReplaceText(const IdrString& text, const IdrString& from, const IdrString& to);
IdrString intToHex(int value, int digits);

void initItem(DecompileItem* item);
void assignItem(DecompileItem* dst, const DecompileItem* src);
IdrString getString(const DecompileItem* item, std::uint8_t precedence);
IdrString getDirectCondition(char c);
IdrString getInvertCondition(char c);

IdrString getImmString(int val);
IdrString getImmString(const IdrString& type_name, int val);
IdrString getDecompilerRegisterName(int idx);
IdrString makeGvarName(DWord adr);
IdrString getDefaultProcName(DWord adr);
void makeGvar(InfoRec* rec, DWord adr, DWord xref_adr = 0);

std::uint8_t getTypeKind(const IdrString& type_name, int* size = nullptr);
IdrString extractProcName(const IdrString& name);
IdrString extractClassName(const IdrString& name);
bool isExit(DWord from_adr);

}  // namespace decompile
}  // namespace idr
