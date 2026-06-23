#include "idr/decompile.h"

#include <algorithm>
#include <cstdio>

namespace idr {
namespace decompile {

IdrString Namer::makeName(const IdrString& pattern) {
    char name[1024]{};

    if (!pattern.empty() && pattern[0] == 'T') {
        int idx = -1;
        const int len = std::snprintf(name, sizeof(name), "_%s_", pattern.c_str() + 1);
        for (int n = 0; n <= max_idx_; ++n) {
            std::snprintf(name + len, sizeof(name) - static_cast<std::size_t>(len), "%d", n);
            const IdrString candidate(name);
            if (std::find(names_.begin(), names_.end(), candidate) != names_.end()) {
                idx = n;
            }
        }
        if (idx == -1) {
            names_.push_back(name);
            if (max_idx_ == -1) {
                max_idx_ = 0;
            }
        } else {
            std::snprintf(name + len, sizeof(name) - static_cast<std::size_t>(len), "%d", idx + 1);
            names_.push_back(name);
            if (idx + 1 > max_idx_) {
                max_idx_ = idx + 1;
            }
        }
    }
    return name;
}

}  // namespace decompile
}  // namespace idr
