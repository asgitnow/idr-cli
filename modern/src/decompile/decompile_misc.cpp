#include "idr/decompile.h"

#include "core/address.h"
#include "decompile/decompile_bridge.h"

#include <array>
#include <cctype>

namespace idr {
namespace decompile {

namespace {

constexpr std::array<const char*, 8> kReg32Tab = {"EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"};

IdrString upperCopy(const char* s) {
    IdrString out = s;
    for (char& c : out) {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    return out;
}

}  // namespace

IdrString getImmString(int val) {
    if (val > -16 && val < 16) {
        return std::to_string(val);
    }
    IdrString res = "$" + address::val2Str0(static_cast<DWord>(val));
    if (DecompileSession::current() &&
        !bridgeIsValidImageAdr(static_cast<DWord>(val))) {
        res += "{" + std::to_string(val) + "}";
    }
    return res;
}

IdrString getImmString(const IdrString& /*type_name*/, int val) {
    // Batch 7a: type-aware formatting deferred to 7b (needs GetTypeKind).
    return getImmString(val);
}

IdrString getDecompilerRegisterName(int idx) {
    if (idx < 0 || idx >= 32) {
        return "?";
    }
    if (idx >= 16) {
        return upperCopy(kReg32Tab[static_cast<std::size_t>(idx - 16)]);
    }
    if (idx >= 8) {
        return upperCopy(kReg32Tab[static_cast<std::size_t>(idx - 8)]);
    }
    return upperCopy(kReg32Tab[static_cast<std::size_t>(idx)]);
}

IdrString makeGvarName(DWord adr) {
    return "gvar_" + address::val2Str8(adr);
}

IdrString getDefaultProcName(DWord adr) {
    return "sub_" + address::val2Str8(adr);
}

void makeGvar(InfoRec* rec, DWord adr, DWord xref_adr) {
    if (!rec) {
        return;
    }
    if (!rec->hasName()) {
        rec->setName(makeGvarName(adr));
    }
    if (xref_adr) {
        rec->addXref('C', xref_adr, 0);
    }
}

}  // namespace decompile
}  // namespace idr
