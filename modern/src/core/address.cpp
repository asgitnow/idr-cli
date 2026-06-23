#include <core/address.h>

#include <cstdio>
#include <string>

namespace idr {
namespace address {

namespace {

std::string val2Hex(Address val, int minDigits) {
    char buffer[16]{};
    if (minDigits <= 0) {
        std::snprintf(buffer, sizeof(buffer), "%X", val);
    } else {
        std::snprintf(buffer, sizeof(buffer), "%0*X", minDigits, val);
    }
    return buffer;
}

}  // namespace

std::string val2Str0(Address val) {
    return val2Hex(val, 0);
}

std::string val2Str1(Address val) {
    return val2Hex(val, 1);
}

std::string val2Str2(Address val) {
    return val2Hex(val, 2);
}

std::string val2Str4(Address val) {
    return val2Hex(val, 4);
}

std::string val2Str5(Address val) {
    return val2Hex(val, 5);
}

std::string val2Str8(Address val) {
    return val2Hex(val, 8);
}

int adr2Pos(const SegmentInfo* segments, int segmentCount, Address adr) {
    int ofs = 0;
    for (int i = 0; i < segmentCount; ++i) {
        const SegmentInfo& seg = segments[i];
        if (seg.Start <= adr && adr < seg.Start + seg.Size) {
            if (seg.Flags & kSegmentUnmappedFlag) {
                return -1;
            }
            return ofs + static_cast<int>(adr - seg.Start);
        }
        if (!(seg.Flags & kSegmentUnmappedFlag)) {
            ofs += static_cast<int>(seg.Size);
        }
    }
    return -2;
}

int adr2Pos(const std::vector<SegmentInfo>& segments, Address adr) {
    return adr2Pos(segments.data(), static_cast<int>(segments.size()), adr);
}

Address pos2Adr(const SegmentInfo* segments, int segmentCount, int pos) {
    int fromPos = 0;
    int toPos = 0;
    for (int i = 0; i < segmentCount; ++i) {
        const SegmentInfo& seg = segments[i];
        if (!(seg.Flags & kSegmentUnmappedFlag)) {
            fromPos = toPos;
            toPos += static_cast<int>(seg.Size);
            if (fromPos <= pos && pos < toPos) {
                return seg.Start + static_cast<Address>(pos - fromPos);
            }
        }
    }
    return 0;
}

Address pos2Adr(const std::vector<SegmentInfo>& segments, int pos) {
    return pos2Adr(segments.data(), static_cast<int>(segments.size()), pos);
}

}  // namespace address
}  // namespace idr
