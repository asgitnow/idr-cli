#include "idr/decompile.h"

#include "core/address.h"
#include "decompile/decompile_bridge.h"

#include <memory>

namespace idr {
namespace decompile {

DecompileEnv::DecompileEnv(DecompileSession& session, DWord start_adr, int size, InfoRec* rec)
    : start_adr(start_adr), size(size), session_(session) {
    stack_size = 0x8000;
    if (rec && rec->procInfo()) {
        stack_size = static_cast<DWord>(rec->procInfo()->stack_size);
        if (!stack_size) {
            stack_size = 0x8000;
        }
        bp_based = (rec->procInfo()->flags & PF_BPBASED) != 0;
        embedded = (rec->procInfo()->flags & PF_EMBED) != 0;
    }
    stack = std::make_unique<DecompileItem[]>(stack_size);
    namer = std::make_unique<Namer>();
}

DecompileEnv::~DecompileEnv() = default;

IdrString DecompileEnv::getFieldName(const InfoFieldInfo* f_info) {
    if (!f_info) {
        return "?f";
    }
    if (f_info->name.empty()) {
        return "?f" + address::val2Str0(static_cast<DWord>(f_info->offset));
    }
    return f_info->name;
}

IdrString DecompileEnv::getArgName(const ArgInfo* arg_info) {
    if (!arg_info) {
        return "arg_?";
    }
    if (arg_info->name.empty()) {
        return "arg_" + address::val2Str0(static_cast<DWord>(arg_info->ndx));
    }
    return arg_info->name;
}

IdrString DecompileEnv::getGvarName(DWord adr) {
    if (!bridgeIsValidImageAdr(adr)) {
        return "?";
    }
    if (InfoRec* rec = bridgeGetInfoRec(adr)) {
        if (rec->hasName()) {
            return rec->getName();
        }
    }
    return makeGvarName(adr);
}

IdrString DecompileEnv::getLvarName(int ofs, const IdrString& type) {
    (void)type;
    return "lvar_" + address::val2Str0(static_cast<DWord>(ofs));
}

void DecompileEnv::assignItem(DecompileItem* dst, const DecompileItem* src) {
    idr::decompile::assignItem(dst, src);
}

void DecompileEnv::addToBody(const IdrString& src) {
    body.add(src);
}

void DecompileEnv::addToBody(const StringList* src) {
    if (!src) {
        return;
    }
    for (int i = 0; i < src->count(); ++i) {
        body.add((*src)[i]);
    }
}

bool DecompileEnv::isExitAtBodyEnd() const {
    if (body.count() == 0) {
        return false;
    }
    return sameText(body[body.count() - 1], "Exit;");
}

void DecompileEnv::outputSourceCodeLine(const IdrString& line) {
    IdrString padded;
    padded.assign(static_cast<std::size_t>(kTabSize * indent), ' ');
    padded += line;
    body.add(padded);
}

void DecompileEnv::outputSourceCode() {
    alarm = false;
    indent = 0;
    for (int n = 0; n < body.count(); ++n) {
        outputSourceCodeLine(body[n]);
    }
}

void DecompileEnv::decompileProc() {
    embedded_list.clear();

    InfoRec* rec = bridgeGetInfoRec(start_adr);
    if (!rec || !rec->procInfo()) {
        throw std::runtime_error("DecompileEnv::decompileProc: incomplete prototype");
    }

    auto de = std::make_unique<Decompiler>(this);
    if (!de->init(start_adr)) {
        throw std::runtime_error("Prototype is not completed");
    }
    de->initFlags();
    de->setStop(start_adr + static_cast<DWord>(size));

    proc_name = rec->getName();
    addToBody(rec->makePrototype(start_adr, true, false, false, true, false));

    if (!rec->procInfo()->locals.empty()) {
        for (const LocalInfo& loc : rec->procInfo()->locals) {
            getLvarName(loc.ofs, loc.type_def);
        }
        addToBody("var");
        for (const LocalInfo& loc : rec->procInfo()->locals) {
            addToBody("  " + getLvarName(loc.ofs, loc.type_def) + ":" + loc.type_def + ";");
        }
    }

    addToBody("begin");

    const DWord ep = session_.analyze().entryPoint();
    if (start_adr != ep) {
        if (rec->kind == ikConstructor) {
            de->decompile(start_adr, kCfConstructor, nullptr);
        } else if (rec->kind == ikDestructor) {
            de->decompile(start_adr, kCfDestructor, nullptr);
        } else {
            de->decompile(start_adr, 0, nullptr);
        }
    } else {
        de->decompile(start_adr, 0, nullptr);
    }

    addToBody("end");
}

}  // namespace decompile
}  // namespace idr
