#include "idr/info.h"

#include <core/address.h>
#include "kb/kb_util.h"

#include <algorithm>

namespace idr {

InfoRec::InfoRec(std::uint8_t kind) : kind(kind) {
    if (kind == ikResString) {
        rs_info = std::make_unique<InfoResStringInfo>();
    } else if (kind == ikVMT) {
        vmt_info = std::make_unique<InfoVmtInfo>();
    } else if (isProcKind(kind)) {
        proc_info = std::make_unique<InfoProcInfo>();
    }
}

InfoRec::~InfoRec() = default;

void InfoRec::ensurePayloadForKind() {
    if (kind == ikResString && !rs_info) {
        rs_info = std::make_unique<InfoResStringInfo>();
    }
    if (kind == ikVMT && !vmt_info) {
        vmt_info = std::make_unique<InfoVmtInfo>();
    }
    if (isProcKind(kind) && !proc_info) {
        proc_info = std::make_unique<InfoProcInfo>();
    }
}

bool InfoRec::hasName() const {
    return !name_.empty();
}

IdrString InfoRec::getName() const {
    return name_;
}

int InfoRec::getNameLength() const {
    return static_cast<int>(name_.size());
}

void InfoRec::setName(const IdrString& value) {
    name_ = value;
    if (!extract_class_name(name_).empty() && isProcKind(kind) && proc_info) {
        proc_info->flags |= PF_METHOD;
    }
}

void InfoRec::concatName(const IdrString& value) {
    name_ += value;
}

bool InfoRec::sameName(const IdrString& value) const {
    return idr_same_text(name_, value);
}

void InfoRec::addXref(char type, std::uint32_t adr, int offset) {
    const std::uint32_t key = adr + static_cast<std::uint32_t>(offset);
    auto it = std::lower_bound(xrefs.begin(), xrefs.end(), key,
                               [](const XrefRec& rec, std::uint32_t value) {
                                   return rec.adr + static_cast<std::uint32_t>(rec.offset) < value;
                               });
    if (it != xrefs.end() && it->adr + static_cast<std::uint32_t>(it->offset) == key) {
        return;
    }
    XrefRec rec;
    rec.type = type;
    rec.adr = adr;
    rec.offset = offset;
    xrefs.insert(it, rec);
}

void InfoRec::deleteXref(std::uint32_t adr) {
    xrefs.erase(std::remove_if(xrefs.begin(), xrefs.end(),
                               [adr](const XrefRec& rec) { return adr == rec.adr + static_cast<std::uint32_t>(rec.offset); }),
                xrefs.end());
}

IdrString InfoRec::makePrototype(std::uint32_t adr, bool show_kind, bool show_tail, bool multiline,
                                 bool full_name, bool all_args) const {
    if (!proc_info) {
        return {};
    }

    IdrString result;
    if (show_kind) {
        if (kind == ikConstructor) {
            result += "constructor";
        } else if (kind == ikDestructor) {
            result += "destructor";
        } else if (kind == ikFunc) {
            result += "function";
        } else if (kind == ikProc) {
            result += "procedure";
        }
        if (!result.empty()) {
            result += ' ';
        }
    }

    if (!name_.empty()) {
        result += full_name ? name_ : extract_proc_name(name_);
    } else {
        result += defaultProcName(adr);
    }

    const int args_num = static_cast<int>(proc_info->args.size());
    int num = args_num;
    int first_arg = 0;

    if (num && !all_args) {
        if (kind == ikConstructor || kind == ikDestructor) {
            first_arg = 2;
            num -= 2;
        } else if (proc_info->flags & PF_ALLMETHODS) {
            first_arg = 1;
            --num;
        }
    }

    if (num > 0) {
        result += '(';
        if (multiline) {
            result += "\r\n";
        }
        for (int n = first_arg; n < args_num; ++n) {
            if (n != first_arg) {
                result += ';';
                if (multiline) {
                    result += "\r\n";
                } else {
                    result += ' ';
                }
            }
            const ArgInfo& arg = proc_info->args[static_cast<std::size_t>(n)];
            if (arg.tag == 0x22) {
                result += "var ";
            } else if (arg.tag == 0x23) {
                result += "const ";
            }
            result += arg.name.empty() ? "?" : arg.name;
            result += ':';
            if (!arg.type_def.empty() && arg.type_def.size() > 1 && arg.type_def[1] >= 'A' &&
                arg.type_def[1] <= 'z') {
                result += arg.type_def;
            } else {
                result += "?";
            }
        }
        if (multiline) {
            result += "\r\n";
        }
        result += ')';
    }

    if (kind == ikFunc) {
        result += ':';
        result += type.empty() ? "?" : trim_type_name(type);
    }
    result += ';';

    const std::uint8_t call_kind = static_cast<std::uint8_t>(proc_info->flags & 7u);
    switch (call_kind) {
        case 1:
            result += " cdecl;";
            break;
        case 2:
            result += " pascal;";
            break;
        case 3:
            result += " stdcall;";
            break;
        case 4:
            result += " safecall;";
            break;
        default:
            break;
    }

    IdrString arg_regs;
    if (!call_kind) {
        for (int n = 0; n < args_num; ++n) {
            const ArgInfo& arg = proc_info->args[static_cast<std::size_t>(n)];
            if (arg.ndx == 0) {
                arg_regs += 'A';
            } else if (arg.ndx == 1) {
                arg_regs += 'D';
            } else if (arg.ndx == 2) {
                arg_regs += 'C';
            }
        }
    }

    if (show_tail) {
        if (!arg_regs.empty()) {
            result += " in" + arg_regs;
        }
        if (proc_info->ret_bytes) {
            result += " RET" + address::val2Str0(proc_info->ret_bytes);
        }
        if (proc_info->flags & PF_ARGSIZEG) {
            result += '+';
        }
        if (proc_info->flags & PF_ARGSIZEL) {
            result += '-';
        }
    }

    return result;
}

IdrString defaultProcName(std::uint32_t adr) {
    return "sub_" + address::val2Str8(adr);
}

void InfoStore::resize(std::size_t slot_count) {
    slots_.resize(slot_count);
}

void InfoStore::clear() {
    slots_.clear();
}

InfoRec* InfoStore::get(int pos) {
    if (pos < 0 || static_cast<std::size_t>(pos) >= slots_.size()) {
        return nullptr;
    }
    return slots_[static_cast<std::size_t>(pos)].get();
}

const InfoRec* InfoStore::get(int pos) const {
    if (pos < 0 || static_cast<std::size_t>(pos) >= slots_.size()) {
        return nullptr;
    }
    return slots_[static_cast<std::size_t>(pos)].get();
}

InfoRec* InfoStore::getByAddress(std::uint32_t adr, const std::vector<SegmentInfo>& segments) {
    const int pos = address::adr2Pos(segments, adr);
    if (pos < 0) {
        return nullptr;
    }
    return get(pos);
}

const InfoRec* InfoStore::getByAddress(std::uint32_t adr, const std::vector<SegmentInfo>& segments) const {
    const int pos = address::adr2Pos(segments, adr);
    if (pos < 0) {
        return nullptr;
    }
    return get(pos);
}

InfoRec* InfoStore::create(int pos, std::uint8_t kind) {
    if (pos < 0) {
        return nullptr;
    }
    if (static_cast<std::size_t>(pos) >= slots_.size()) {
        slots_.resize(static_cast<std::size_t>(pos) + 1);
    }
    auto rec = std::make_unique<InfoRec>(kind);
    InfoRec* raw = rec.get();
    slots_[static_cast<std::size_t>(pos)] = std::move(rec);
    return raw;
}

void InfoStore::set(int pos, std::unique_ptr<InfoRec> rec) {
    if (pos < 0) {
        return;
    }
    if (static_cast<std::size_t>(pos) >= slots_.size()) {
        slots_.resize(static_cast<std::size_t>(pos) + 1);
    }
    slots_[static_cast<std::size_t>(pos)] = std::move(rec);
}

std::unique_ptr<InfoRec> InfoStore::take(int pos) {
    if (pos < 0 || static_cast<std::size_t>(pos) >= slots_.size()) {
        return nullptr;
    }
    return std::move(slots_[static_cast<std::size_t>(pos)]);
}

void InfoStore::forEach(const std::function<void(int pos, InfoRec& rec)>& fn) {
    for (std::size_t i = 0; i < slots_.size(); ++i) {
        if (slots_[i]) {
            fn(static_cast<int>(i), *slots_[i]);
        }
    }
}

void InfoStore::forEach(const std::function<void(int pos, const InfoRec& rec)>& fn) const {
    for (std::size_t i = 0; i < slots_.size(); ++i) {
        if (slots_[i]) {
            fn(static_cast<int>(i), *slots_[i]);
        }
    }
}

int InfoStore::countNonNull() const {
    int count = 0;
    for (const auto& slot : slots_) {
        if (slot) {
            ++count;
        }
    }
    return count;
}

}  // namespace idr
