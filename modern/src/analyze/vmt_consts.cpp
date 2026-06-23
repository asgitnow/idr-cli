#include "idr/analyze.h"

namespace idr {
namespace analyze {

void setVmtConstants(VmtConstants* vmt, int delphi_version) {
    if (!vmt) {
        return;
    }
    switch (delphi_version) {
        case 2:
            *vmt = {-0x34, 0, 0, -0x30, -0x2C, -0x28, -0x24, -0x20, -0x1C, -0x18, -0x14, -4};
            break;
        case 3:
            *vmt = {-0x40, -0x3C, -0x38, -0x34, -0x30, -0x2C, -0x28, -0x24, -0x20, -0x1C, -0x18, -4};
            break;
        case 4:
        case 5:
        case 6:
        case 7:
        case 2005:
        case 2006:
        case 2007:
            *vmt = {-0x4C, -0x48, -0x44, -0x40, -0x3C, -0x38, -0x34, -0x30, -0x2C, -0x28, -0x24, -4};
            break;
        case 2009:
        case 2010:
        case 2011:
        case 2012:
        case 2013:
        case 2014:
            *vmt = {-0x58, -0x54, -0x50, -0x4C, -0x48, -0x44, -0x40, -0x3C, -0x38, -0x34, -0x30, -4};
            break;
        default:
            *vmt = {-0x4C, -0x48, -0x44, -0x40, -0x3C, -0x38, -0x34, -0x30, -0x2C, -0x28, -0x24, -4};
            break;
    }
}

}  // namespace analyze
}  // namespace idr
