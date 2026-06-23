#include "idr/decompile.h"

#include "decompile/decompile_bridge.h"

namespace idr {
namespace decompile {

namespace {

analyze::AnalyzeContext& ctx() {
    auto* s = DecompileSession::current();
    if (!s) {
        throw std::runtime_error("DecompileSession not active");
    }
    return s->analyze();
}

IdrString subString(const IdrString& s, int one_based_start, int len) {
    if (one_based_start < 1 || static_cast<std::size_t>(one_based_start) > s.size()) {
        return {};
    }
    const std::size_t start = static_cast<std::size_t>(one_based_start - 1);
    return s.substr(start, static_cast<std::size_t>(len));
}

}  // namespace

IdrString extractProcName(const IdrString& name) {
    if (name.empty()) {
        return {};
    }
    const int pos = dstrPos(name, ".");
    if (pos) {
        return subString(name, pos + 1, static_cast<int>(name.size()) - pos);
    }
    return name;
}

IdrString extractClassName(const IdrString& name) {
    if (name.empty()) {
        return {};
    }
    const int pos = dstrPos(name, ".");
    if (pos) {
        return subString(name, 1, pos - 1);
    }
    return name;
}

std::uint8_t getTypeKind(const IdrString& type_name, int* size) {
    if (size) {
        *size = 4;
    }
    if (type_name.empty()) {
        return ikUnknown;
    }
    if (type_name.find("array of") != IdrString::npos) {
        return ikDynArray;
    }
    if (type_name.find("array") != IdrString::npos) {
        return ikArray;
    }

    IdrString name = type_name;
    const std::size_t dot = name.rfind('.');
    if (dot != IdrString::npos && dot + 1 < name.size() && name[dot + 1] != ':') {
        name = name.substr(dot + 1);
    }

    if (sameText(name, "Byte")) {
        if (size) {
            *size = 1;
        }
        return ikInteger;
    }
    if (sameText(name, "Word")) {
        if (size) {
            *size = 2;
        }
        return ikInteger;
    }
    if (sameText(name, "Dword")) {
        return ikInteger;
    }
    if (!name.empty() && name[0] == '^') {
        return ikPointer;
    }
    if (sameText(name, "Pointer")) {
        return ikPointer;
    }
    if (sameText(name, "ShortString")) {
        if (size) {
            *size = 256;
        }
        return ikString;
    }
    if (sameText(name, "String") || sameText(name, "AnsiString")) {
        return ikLString;
    }
    if (sameText(name, "WideString")) {
        return ikWString;
    }
    if (sameText(name, "UnicodeString") || sameText(name, "UString")) {
        return ikUString;
    }
    if (sameText(name, "Single") || sameText(name, "Double") || sameText(name, "Extended")) {
        return ikFloat;
    }
    if (sameText(name, "Int64")) {
        if (size) {
            *size = 8;
        }
        return ikInt64;
    }
    return ikUnknown;
}

bool isExit(DWord from_adr) {
    if (!bridgeIsValidCodeAdr(from_adr)) {
        return false;
    }
    const int pos = bridgeAdr2Pos(from_adr);
    if (pos < 0) {
        return false;
    }
    disasm::DisInfo dis{};
    const int len = ctx().disasm().Disassemble(ctx().code() + pos, static_cast<std::int64_t>(from_adr), &dis,
                                               nullptr);
    (void)len;
    return dis.Ret;
}

}  // namespace decompile
}  // namespace idr
