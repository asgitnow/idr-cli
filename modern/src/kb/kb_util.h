#pragma once

#include "idr/kb.h"
#include "idr/platform.h"

namespace idr {

int idr_stricmp(const char* a, const char* b);
inline int idr_stricmp(const char* a, const idr::BYTE* b) {
    return idr_stricmp(a, reinterpret_cast<const char*>(b));
}
bool idr_same_text(const IdrString& a, const IdrString& b);
IdrString extract_proc_name(const IdrString& name);
IdrString extract_class_name(const IdrString& name);
IdrString trim_type_name(const IdrString& type_name);
std::size_t idr_last_delimiter(const IdrString& s, const char* delimiters);
IdrString idr_sub_string(const IdrString& s, std::size_t index1, std::size_t count);

}  // namespace idr
