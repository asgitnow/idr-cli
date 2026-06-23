#pragma once

// Address helpers migrated from Misc.cpp (Adr2Pos / Pos2Adr / Val2Str*).

#include <idr/types.h>

#include <cstdint>
#include <string>
#include <vector>

namespace idr {
namespace address {

using Address = std::uint32_t;

constexpr std::uint32_t kSegmentUnmappedFlag = 0x80000;

std::string val2Str0(Address val);
std::string val2Str1(Address val);
std::string val2Str2(Address val);
std::string val2Str4(Address val);
std::string val2Str5(Address val);
std::string val2Str8(Address val);

int adr2Pos(const SegmentInfo* segments, int segmentCount, Address adr);
int adr2Pos(const std::vector<SegmentInfo>& segments, Address adr);

Address pos2Adr(const SegmentInfo* segments, int segmentCount, int pos);
Address pos2Adr(const std::vector<SegmentInfo>& segments, int pos);

}  // namespace address
}  // namespace idr
