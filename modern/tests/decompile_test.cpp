#include "idr/decompile.h"

#include <cassert>
#include <cstdio>
#include <iostream>
#include <string>

namespace {

int fail(const char* msg) {
    std::fprintf(stderr, "decompile_test FAIL: %s\n", msg);
    return 1;
}

}  // namespace

int main() {
    using namespace idr::decompile;

    DecompileItem item{};
    initItem(&item);
    item.flags = kIfIntVal;
    item.int_value = 5;
    item.type = "Integer";
    if (getString(&item, kPrecAtom) != "5") {
        return fail("getString int literal");
    }

    if (getImmString(5) != "5") {
        return fail("getImmString small int");
    }
    if (getImmString(0x100).substr(0, 1) != "$") {
        return fail("getImmString hex prefix");
    }

    if (getDecompilerRegisterName(0) != "EAX") {
        return fail("register name EAX");
    }
    if (makeGvarName(0x401000) != "gvar_00401000") {
        return fail("makeGvarName");
    }

    Namer namer;
    idr::IdrString t1 = namer.makeName("TTemp");
    idr::IdrString t2 = namer.makeName("TTemp");
    if (t1.empty() || t2.empty() || t1 == t2) {
        return fail("Namer::makeName unique");
    }

    if (!sameText("Begin", "begin")) {
        return fail("sameText");
    }
    if (dstrPos("case X of", "case ") != 1) {
        return fail("dstrPos");
    }
    if (dstrAt("abc", 2) != 'b') {
        return fail("dstrAt");
    }

    std::printf("decompile_test OK: misc helpers + Namer\n");
    return 0;
}
