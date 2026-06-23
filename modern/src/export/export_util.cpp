#include "export/export_util.h"

#include <core/address.h>

#include <cstdio>

namespace idr {
namespace export_fmt {

namespace {

constexpr const char* kTypeKinds[] = {
    "Unknown",     "Integer",     "Char",         "Enumeration", "Float",      "ShortString",
    "Set",         "Class",       "Method",       "WChar",       "AnsiString", "WideString",
    "Variant",     "Array",       "Record",       "Interface",   "Int64",      "DynArray",
    "UString",     "ClassRef",    "Pointer",      "Procedure",
};

}  // namespace

const char* typeKindName(std::uint8_t kind) {
    if (kind < sizeof(kTypeKinds) / sizeof(kTypeKinds[0])) {
        return kTypeKinds[kind];
    }
    return "";
}

std::string guidToString(const Byte* guid) {
    if (!guid) {
        return {};
    }

    std::string result = "['{";
    for (int i = 0; i < 16; ++i) {
        int n = i;
        switch (i) {
            case 0:
                n = 3;
                break;
            case 1:
                n = 2;
                break;
            case 2:
                n = 1;
                break;
            case 3:
                n = 0;
                break;
            case 4:
                n = 5;
                break;
            case 5:
                n = 4;
                break;
            case 6:
                n = 7;
                break;
            case 7:
                n = 6;
                break;
            default:
                break;
        }
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            result += '-';
        }
        char sbyte[8];
        std::snprintf(sbyte, sizeof(sbyte), "%02X", guid[n]);
        result += sbyte;
    }
    result += "}']";
    return result;
}

std::string makePicodeComment(const Picode* picode) {
    if (!picode) {
        return {};
    }
    if (picode->op == OP_CALL || picode->op == OP_COMMENT) {
        return picode->name;
    }
    if (!picode->name.empty()) {
        return picode->name + ".?f" + address::val2Str0(static_cast<address::Address>(picode->ofs.offset)) + ":?";
    }
    return {};
}

}  // namespace export_fmt
}  // namespace idr
