#pragma once

// Platform type aliases replacing VCL/Borland types (T-011).

#include <memory>
#include <string>
#include <vector>

namespace idr {

using IdrString = std::string;

template <typename T>
using IdrVector = std::vector<T>;

template <typename T>
using IdrUniquePtr = std::unique_ptr<T>;

}  // namespace idr
