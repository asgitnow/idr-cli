#include <idr/types.h>

#include <cassert>

static_assert(drUnit == 0x64, "drUnit must match Main.h");
static_assert(cfCode == 0x00000001, "cfCode must match Main.h");
static_assert(ikInteger == 0x01, "ikInteger must match Main.h");
static_assert(MAX_ITEMS == 0x10000, "MAX_ITEMS must match Main.h");

int main() {
    CaseInfo caseInfo{};
    caseInfo.caseno = 1;
    caseInfo.count = 2;
    assert(caseInfo.caseno == 1);

    UnitRec unit{};
    unit.names.push_back("System");
    assert(unit.names.size() == 1);

    PROCHISTORYREC history{};
    history.adr = 0x401000;
    assert(history.adr == 0x401000);

    return 0;
}
