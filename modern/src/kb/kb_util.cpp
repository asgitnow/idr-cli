#include "kb/kb_util.h"

#include <algorithm>
#include <cctype>
#include <cstring>

namespace idr {

int idr_stricmp(const char* a, const char* b) {
#if defined(_WIN32)
    return _stricmp(a, b);
#else
    if (!a || !b) {
        return (a == b) ? 0 : (a ? 1 : -1);
    }
    while (*a && *b) {
        const int ca = std::tolower(static_cast<unsigned char>(*a));
        const int cb = std::tolower(static_cast<unsigned char>(*b));
        if (ca != cb) {
            return ca - cb;
        }
        ++a;
        ++b;
    }
    return std::tolower(static_cast<unsigned char>(*a)) - std::tolower(static_cast<unsigned char>(*b));
#endif
}

bool idr_same_text(const IdrString& a, const IdrString& b) {
    return idr_stricmp(a.c_str(), b.c_str()) == 0;
}

IdrString extract_proc_name(const IdrString& name) {
    if (name.empty()) {
        return {};
    }
    const auto pos = name.find('.');
    if (pos != IdrString::npos) {
        return name.substr(pos + 1);
    }
    return name;
}

IdrString extract_class_name(const IdrString& name) {
    if (name.empty()) {
        return {};
    }
    const auto pos = name.find('.');
    if (pos != IdrString::npos && pos > 0) {
        return name.substr(0, pos);
    }
    return {};
}

IdrString trim_type_name(const IdrString& type_name) {
    if (type_name.empty()) {
        return type_name;
    }
    const auto pos = type_name.find('.');
    if (pos == IdrString::npos || pos == 0) {
        return type_name;
    }
    if (pos + 1 < type_name.size() && type_name[pos + 1] == '.') {
        return type_name;
    }
    const char* p = type_name.c_str();
    while (*p) {
        const char c = *p++;
        if (c == '.') {
            break;
        }
        if (c < '0' || c == '<') {
            return type_name;
        }
    }
    return extract_proc_name(type_name);
}

std::size_t idr_last_delimiter(const IdrString& s, const char* delimiters) {
    std::size_t last = IdrString::npos;
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (std::strchr(delimiters, s[i]) != nullptr) {
            last = i;
        }
    }
    return last;
}

IdrString idr_sub_string(const IdrString& s, std::size_t index1, std::size_t count) {
    if (index1 == 0 || index1 > s.size()) {
        return {};
    }
    const std::size_t start = index1 - 1;
    if (start >= s.size()) {
        return {};
    }
    return s.substr(start, count);
}

}  // namespace idr
