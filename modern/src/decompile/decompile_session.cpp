#include "idr/decompile.h"

#include <cctype>
#include <cstdio>

namespace idr {
namespace decompile {

thread_local DecompileSession* DecompileSession::current_{nullptr};

DecompileSession::DecompileSession(analyze::AnalyzeContext& ctx) : ctx_(ctx) {}

DecompileSession* DecompileSession::current() {
    return current_;
}

void DecompileSession::setCurrent(DecompileSession* s) {
    current_ = s;
}

std::vector<IdrString> DecompileSession::decompileProc(DWord start_adr, int size) {
    InfoRec* rec = ctx_.getInfoRecByAdr(start_adr);
    if (!rec) {
        throw std::runtime_error("no InfoRec for decompile address");
    }
    const int proc_size = size > 0 ? size : ctx_.getProcSize(start_adr);
    if (proc_size <= 0) {
        throw std::runtime_error("invalid proc size");
    }

    setCurrent(this);
    setCurProcAdr(start_adr);

    DecompileEnv env(*this, start_adr, proc_size, rec);
    env.decompileProc();

    std::vector<IdrString> out;
    out.reserve(static_cast<std::size_t>(env.body.count()));
    for (int i = 0; i < env.body.count(); ++i) {
        out.push_back(env.body[i]);
    }
    return out;
}

std::vector<IdrString> DecompileSession::decompileProc(DWord start_adr, InfoRec* rec) {
    if (!rec) {
        throw std::runtime_error("no InfoRec for decompile");
    }
    return decompileProc(start_adr, ctx_.getProcSize(start_adr));
}

char dstrAt(const IdrString& s, int one_based) {
    if (one_based < 1 || static_cast<std::size_t>(one_based) > s.size()) {
        return '\0';
    }
    return s[static_cast<std::size_t>(one_based - 1)];
}

int dstrPos(const IdrString& s, const char* sub) {
    const auto p = s.find(sub);
    if (p == IdrString::npos) {
        return 0;
    }
    return static_cast<int>(p + 1);
}

bool sameText(const IdrString& a, const IdrString& b) {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

IdrString ansiReplaceText(const IdrString& text, const IdrString& from, const IdrString& to) {
    if (from.empty()) {
        return text;
    }
    IdrString result = text;
    std::size_t pos = 0;
    while ((pos = result.find(from, pos)) != IdrString::npos) {
        result.replace(pos, from.size(), to);
        pos += to.size();
    }
    return result;
}

IdrString intToHex(int value, int digits) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%0*X", digits, value & 0xFFFFFFFF);
    return buf;
}

void initItem(DecompileItem* item) {
    item->flags = 0;
    item->precedence = kPrecAtom;
    item->size = 0;
    item->offset = 0;
    item->int_value = 0;
    item->value.clear();
    item->value1.clear();
    item->type.clear();
    item->name.clear();
}

void assignItem(DecompileItem* dst, const DecompileItem* src) {
    dst->flags = src->flags;
    dst->precedence = src->precedence;
    dst->size = src->size;
    dst->offset = src->offset;
    dst->int_value = src->int_value;
    dst->value = src->value;
    dst->value1 = src->value1;
    dst->type = src->type;
    dst->name = src->name;
}

IdrString getString(const DecompileItem* item, std::uint8_t precedence) {
    IdrString val = item->value;
    if (val.empty()) {
        if (item->flags & kIfIntVal) {
            return getImmString(item->type, static_cast<int>(item->int_value));
        }
        if (!item->name.empty()) {
            val = item->name;
        }
    }
    if (item->precedence && item->precedence < precedence) {
        return "(" + val + ")";
    }
    return val;
}

IdrString getDirectCondition(char c) {
    static const char* kDirect[19] = {"", "", "<", ">=", "=", "<>", "<=", ">", "", "", "", "", "<", ">=",
                                        "<=", ">", "not in", "in", "is"};
    if (c >= 'A') {
        return kDirect[c - 'A'];
    }
    return "?";
}

IdrString getInvertCondition(char c) {
    static const char* kInvert[19] = {"", "", ">=", "<", "<>", "=", ">", "<=", "", "", "", "", ">=",
                                        "<", ">", "<=", "in", "not in", "is not"};
    if (c >= 'A') {
        return kInvert[c - 'A'];
    }
    return "?";
}

}  // namespace decompile
}  // namespace idr
