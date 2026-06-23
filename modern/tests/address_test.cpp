#include <core/address.h>

#include <cassert>
#include <vector>

int main() {
    using idr::address::adr2Pos;
    using idr::address::pos2Adr;
    using idr::address::val2Str0;
    using idr::address::val2Str2;
    using idr::address::val2Str4;
    using idr::address::val2Str5;
    using idr::address::val2Str8;

    assert(val2Str8(0x00401000) == "00401000");
    assert(val2Str0(0x10) == "10");
    assert(val2Str0(0) == "0");
    assert(val2Str2(0xA) == "0A");
    assert(val2Str4(0x12) == "0012");
    assert(val2Str5(0xABC) == "00ABC");

    std::vector<SegmentInfo> segments = {
        {0x00400000, 0x1000, 0, ""},
        {0x00410000, 0x2000, 0, ""},
    };

    assert(adr2Pos(segments, 0x00400500) == 0x500);
    assert(adr2Pos(segments, 0x00410500) == 0x1000 + 0x500);
    assert(pos2Adr(segments, 0x500) == 0x00400500);
    assert(pos2Adr(segments, 0x1000 + 0x500) == 0x00410500);

    assert(adr2Pos(segments, 0x00300000) == -2);
    assert(pos2Adr(segments, 0x99999) == 0);

    SegmentInfo unmapped{0x00500000, 0x1000, idr::address::kSegmentUnmappedFlag, ""};
    segments.push_back(unmapped);
    assert(adr2Pos(segments, 0x00500100) == -1);

    return 0;
}
