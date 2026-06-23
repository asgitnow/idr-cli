#include "idr/info.h"

#include "kb/kb_util.h"

#include <algorithm>

namespace idr {

InfoVmtInfo::InfoVmtInfo() = default;

void InfoVmtInfo::addInterface(const IdrString& value) {
    interfaces.push_back(value);
}

InfoFieldInfo* InfoVmtInfo::addField(std::uint8_t scope, int offset, int case_id, const IdrString& name,
                                     const IdrString& type) {
    auto it = std::lower_bound(fields.begin(), fields.end(), offset,
                               [](const InfoFieldInfo& field, int ofs) { return field.offset < ofs; });
    if (it != fields.end() && it->offset == offset) {
        if (it->name.empty()) {
            it->name = name;
        }
        if (it->type.empty()) {
            it->type = type;
        }
        return &(*it);
    }
    InfoFieldInfo field;
    field.scope = scope;
    field.offset = offset;
    field.case_id = case_id;
    field.name = name;
    field.type = type;
    fields.insert(it, field);
    return &fields[static_cast<std::size_t>(std::distance(fields.begin(), it))];
}

bool InfoVmtInfo::addMethod(bool abstract, char kind, int id, std::uint32_t address, const IdrString& name) {
    for (auto& rec : methods) {
        if (kind == 'A' || kind == 'V') {
            if (rec.kind == kind && rec.id == id) {
                if (rec.name.empty() && !name.empty()) {
                    rec.name = name;
                }
                return false;
            }
        } else if (rec.kind == kind && rec.address == address) {
            if (rec.name.empty() && !name.empty()) {
                rec.name = name;
            }
            return false;
        }
    }
    MethodRec rec;
    rec.abstract = abstract;
    rec.kind = kind;
    rec.id = id;
    rec.address = address;
    rec.name = name;
    methods.push_back(rec);
    return true;
}

void InfoVmtInfo::removeField(int offset) {
    auto it = std::lower_bound(fields.begin(), fields.end(), offset,
                               [](const InfoFieldInfo& field, int ofs) { return field.offset < ofs; });
    if (it != fields.end() && it->offset == offset) {
        fields.erase(it);
    }
}

InfoProcInfo::InfoProcInfo() = default;

ArgInfo* InfoProcInfo::addArg(const ArgInfo& info) {
    return addArg(info.tag, info.ndx, info.size, info.name, info.type_def);
}

ArgInfo* InfoProcInfo::addArg(std::uint8_t tag, int ofs, int size, const IdrString& name,
                              const IdrString& type_def) {
    if (args.empty()) {
        args.push_back({tag, false, ofs, size, name, type_def});
        return &args.back();
    }

    auto it = std::lower_bound(args.begin(), args.end(), ofs,
                               [](const ArgInfo& arg, int offset) { return arg.ndx < offset; });
    if (it != args.end() && it->ndx == ofs) {
        if (it->name.empty()) {
            it->name = name;
        }
        if (it->type_def.empty()) {
            it->type_def = type_def;
        }
        if (!it->tag) {
            it->tag = tag;
        }
        return &(*it);
    }

    ArgInfo arg{tag, false, ofs, size, name, type_def};
    args.insert(it, arg);
    return &args[static_cast<std::size_t>(std::distance(args.begin(), it))];
}

ArgInfo* InfoProcInfo::getArg(int n) {
    if (n < 0 || static_cast<std::size_t>(n) >= args.size()) {
        return nullptr;
    }
    return &args[static_cast<std::size_t>(n)];
}

void InfoProcInfo::deleteArg(int n) {
    if (n >= 0 && static_cast<std::size_t>(n) < args.size()) {
        args.erase(args.begin() + n);
    }
}

void InfoProcInfo::deleteArgs() {
    args.clear();
}

LocalInfo* InfoProcInfo::addLocal(int ofs, int size, const IdrString& name, const IdrString& type_def) {
    auto it = std::lower_bound(locals.begin(), locals.end(), ofs,
                               [](const LocalInfo& local, int offset) { return local.ofs < offset; });
    if (it != locals.end() && it->ofs == ofs) {
        if (it->name.empty()) {
            it->name = name;
        }
        if (it->type_def.empty()) {
            it->type_def = type_def;
        }
        return &(*it);
    }
    LocalInfo local{ofs, size, name, type_def};
    locals.insert(it, local);
    return &locals[static_cast<std::size_t>(std::distance(locals.begin(), it))];
}

LocalInfo* InfoProcInfo::getLocal(int ofs) {
    auto it = std::lower_bound(locals.begin(), locals.end(), ofs,
                               [](const LocalInfo& local, int offset) { return local.ofs < offset; });
    if (it != locals.end() && it->ofs == ofs) {
        return &(*it);
    }
    return nullptr;
}

LocalInfo* InfoProcInfo::getLocalByName(const IdrString& name) {
    for (auto& local : locals) {
        if (idr_same_text(local.name, name)) {
            return &local;
        }
    }
    return nullptr;
}

void InfoProcInfo::deleteLocal(int n) {
    if (n >= 0 && static_cast<std::size_t>(n) < locals.size()) {
        locals.erase(locals.begin() + n);
    }
}

void InfoProcInfo::deleteLocals() {
    locals.clear();
}

void InfoProcInfo::setLocalType(int ofs, const IdrString& type_def) {
    if (LocalInfo* local = getLocal(ofs)) {
        local->type_def = type_def;
    }
}

}  // namespace idr
