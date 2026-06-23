#include "idr/analyze.h"

namespace idr {
namespace analyze {

const char* stepName(int step) {
    switch (step) {
        case 1:
            return "StrapSysProcs";
        case 2:
            return "FindRTTIs";
        case 3:
            return "FindVMTs";
        case 4:
            return "StrapVMTs";
        case 5:
            return "ScanCode";
        case 6:
            return "ScanVMTs";
        case 7:
            return "ScanConsts";
        case 8:
            return "ScanGetSetStoredProcs";
        case 9:
            return "FindStrings";
        case 10:
            return "AnalyzeCode1";
        case 11:
            return "ScanCode1";
        case 12:
            return "PropagateClassProps";
        case 13:
            return "FindTypeFields";
        case 14:
            return "FindPrototypes";
        case 15:
            return "AnalyzeCode2(args)";
        case 16:
            return "AnalyzeDC";
        case 17:
            return "AnalyzeCode2";
        case 18:
            return "AnalyzeDC";
        case 19:
            return "AnalyzeCode2(final)";
        default:
            return "Unknown";
    }
}

}  // namespace analyze
}  // namespace idr
