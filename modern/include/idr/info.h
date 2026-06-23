#pragma once

// Info records (ported from Infos.h, T-040).

#include "idr/kb.h"
#include "idr/platform.h"
#include "idr/types.h"

#include <cstdint>
#include <functional>
#include <memory>
#include <vector>

namespace idr {

#define PF_MAYBEEMBED 0x80000000u
#define PF_EMBED 0x40000000u
#define PF_VIRTUAL 0x20000000u
#define PF_DYNAMIC 0x10000000u
#define PF_EVENT 0x08000000u
#define PF_OUTEAX 0x04000000u
#define PF_KBPROTO 0x02000000u
#define PF_BPBASED 0x01000000u
#define PF_ARGSIZEG 0x00800000u
#define PF_ARGSIZEL 0x00400000u
#define PF_METHOD 0x00200000u
#define PF_PUBLISHED 0x00100000u
#define PF_ALLMETHODS (PF_METHOD | PF_VIRTUAL | PF_DYNAMIC | PF_EVENT)

#define OP_COMMENT 0x10
#define OP_CALL 0x11

struct MethodRec {
    bool abstract{};
    char kind{};
    int id{};
    std::uint32_t address{};
    IdrString name;
};

struct InfoFieldInfo {
    std::uint8_t scope{};
    int offset{};
    int case_id{};
    IdrString name;
    IdrString type;
    std::vector<XrefRec> xrefs;
};

struct InfoResStringInfo {
    IdrString value;
};

struct Picode {
    std::uint8_t op{};
    union {
        int offset{};
        std::uint32_t address;
    } ofs;
    IdrString name;
};

inline bool isProcKind(std::uint8_t kind) {
    return kind >= ikRefine && kind <= ikFunc;
}

class InfoVmtInfo {
public:
    InfoVmtInfo();
    ~InfoVmtInfo() = default;

    void addInterface(const IdrString& value);
    InfoFieldInfo* addField(std::uint8_t scope, int offset, int case_id, const IdrString& name,
                            const IdrString& type);
    bool addMethod(bool abstract, char kind, int id, std::uint32_t address, const IdrString& name);
    void removeField(int offset);

    std::vector<IdrString> interfaces;
    std::vector<InfoFieldInfo> fields;
    std::vector<MethodRec> methods;
};

class InfoProcInfo {
public:
    InfoProcInfo();
    ~InfoProcInfo() = default;

    ArgInfo* addArg(const ArgInfo& info);
    ArgInfo* addArg(std::uint8_t tag, int ofs, int size, const IdrString& name, const IdrString& type_def);
    ArgInfo* getArg(int n);
    void deleteArg(int n);
    void deleteArgs();
    LocalInfo* addLocal(int ofs, int size, const IdrString& name, const IdrString& type_def);
    LocalInfo* getLocal(int ofs);
    LocalInfo* getLocalByName(const IdrString& name);
    void deleteLocal(int n);
    void deleteLocals();
    void setLocalType(int ofs, const IdrString& type_def);

    std::uint32_t flags{};
    std::uint16_t bp_base{};
    std::uint16_t ret_bytes{};
    int proc_size{};
    int stack_size{};
    std::vector<ArgInfo> args;
    std::vector<LocalInfo> locals;
};

class InfoRec {
public:
    explicit InfoRec(std::uint8_t kind);
    ~InfoRec();

    InfoRec(const InfoRec&) = delete;
    InfoRec& operator=(const InfoRec&) = delete;

    bool hasName() const;
    IdrString getName() const;
    int getNameLength() const;
    void setName(const IdrString& value);
    void concatName(const IdrString& value);
    bool sameName(const IdrString& value) const;

    void addXref(char type, std::uint32_t adr, int offset);
    void deleteXref(std::uint32_t adr);

    IdrString makePrototype(std::uint32_t adr, bool show_kind, bool show_tail, bool multiline,
                            bool full_name, bool all_args) const;

    void ensurePayloadForKind();

    InfoProcInfo* procInfo() {
        return proc_info.get();
    }
    const InfoProcInfo* procInfo() const {
        return proc_info.get();
    }
    InfoVmtInfo* vmtInfo() {
        return vmt_info.get();
    }
    InfoResStringInfo* rsInfo() {
        return rs_info.get();
    }

    std::uint8_t counter{};
    std::uint8_t kind{};
    int kb_idx{-1};
    IdrString type;
    std::unique_ptr<Picode> picode;
    std::vector<XrefRec> xrefs;
    std::unique_ptr<InfoResStringInfo> rs_info;
    std::unique_ptr<InfoVmtInfo> vmt_info;
    std::unique_ptr<InfoProcInfo> proc_info;

private:
    IdrString name_;
};

using PInfoRec = InfoRec*;

class InfoStore {
public:
    void resize(std::size_t slot_count);
    void clear();
    std::size_t size() const {
        return slots_.size();
    }

    InfoRec* get(int pos);
    const InfoRec* get(int pos) const;
    InfoRec* getByAddress(std::uint32_t adr, const std::vector<SegmentInfo>& segments);
    const InfoRec* getByAddress(std::uint32_t adr, const std::vector<SegmentInfo>& segments) const;

    InfoRec* create(int pos, std::uint8_t kind);
    void set(int pos, std::unique_ptr<InfoRec> rec);
    std::unique_ptr<InfoRec> take(int pos);

    void forEach(const std::function<void(int pos, InfoRec& rec)>& fn);
    void forEach(const std::function<void(int pos, const InfoRec& rec)>& fn) const;

    int countNonNull() const;

private:
    std::vector<std::unique_ptr<InfoRec>> slots_;
};

IdrString defaultProcName(std::uint32_t adr);

}  // namespace idr
