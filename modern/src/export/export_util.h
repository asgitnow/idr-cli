#pragma once

#include "idr/info.h"
#include "idr/types.h"

#include <string>

namespace idr {
namespace export_fmt {

const char* typeKindName(std::uint8_t kind);
std::string guidToString(const Byte* guid);
std::string makePicodeComment(const Picode* picode);

}  // namespace export_fmt
}  // namespace idr
