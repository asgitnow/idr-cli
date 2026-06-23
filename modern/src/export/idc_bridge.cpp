#include "export/idc_bridge.h"

#include <cctype>
#include <cstring>

namespace idr {
namespace export_fmt {

bool sameTextIgnoreCase(const IdrString& a, const IdrString& b) {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

bool isValidDelphiName(int len, int pos, const Byte* code) {
    if (!len || !code) {
        return false;
    }
    for (int i = pos; i < pos + len; ++i) {
        const Byte b = code[i];
        if (i == pos) {
            if ((b >= 'A' && b <= 'z') || b == '.' || b == '_' || b == ':') {
                continue;
            }
            return false;
        }
        if (b & 0x80) {
            return false;
        }
    }
    return true;
}

IdrString transformStringForIdc(const char* str, int len) {
    if (!str || len < 0) {
        return {};
    }
    if (len < 0) {
        len = static_cast<int>(std::strlen(str));
    }

    bool in_string = true;
    IdrString res;
    for (int k = 0; k < len; ++k) {
        const unsigned char c = static_cast<unsigned char>(str[k]);
        if (!(c & 0x80) && c <= 13) {
            if (in_string) {
                if (k) {
                    res += "'+";
                }
            } else {
                res += "+";
            }
            res += "#" + std::to_string(c);
            in_string = false;
        } else {
            if (in_string) {
                if (!k) {
                    res += "'";
                }
            } else {
                res += "+";
            }
            in_string = true;
            if (c == '"') {
                res += "\\\"";
            } else if (c == '\'') {
                res += "\\'";
            } else if (c == '\\') {
                res += "\\\\";
            } else if (c > 13) {
                res += static_cast<char>(c);
            }
        }
    }
    if (in_string) {
        res += "'";
    }
    return res;
}

const UnitRec* findUnit(const analyze::AnalyzeContext& ctx, DWord adr) {
    const UnitRec* found = nullptr;
    for (const UnitRec& unit : ctx.units()) {
        if (adr >= static_cast<DWord>(unit.fromAdr) && adr < static_cast<DWord>(unit.toAdr)) {
            found = &unit;
        }
    }
    return found;
}

IdrString unitNameForAdr(const analyze::AnalyzeContext& ctx, DWord adr) {
    const UnitRec* unit = findUnit(ctx, adr);
    if (!unit) {
        return {};
    }
    if (unit->names.size() == 1) {
        return unit->names[0];
    }
    return ".Unit" + std::to_string(unit->iniOrder);
}

DWord getStopAt(const analyze::AnalyzeContext& ctx, DWord vmt_adr) {
    const auto& vmt = ctx.vmt();
    DWord stop_at = ctx.codeBase() + ctx.totalSize();
    const int base_pos = ctx.adr2Pos(vmt_adr);
    if (base_pos < 0) {
        return stop_at;
    }

    int start_off = vmt.intf_table;
    int end_off = vmt.instance_size;
    if (ctx.delphiVersion() == 2) {
        start_off = vmt.init_table;
    }

    int pos = base_pos + start_off;
    for (int off = start_off; off != end_off; off += 4, pos += 4) {
        const DWord pointer = *reinterpret_cast<const DWord*>(ctx.code() + pos);
        if (pointer >= vmt_adr && pointer < stop_at) {
            stop_at = pointer;
        }
    }
    return stop_at;
}

}  // namespace export_fmt
}  // namespace idr
