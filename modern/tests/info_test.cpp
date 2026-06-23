#include "idr/info.h"
#include "idr/types.h"

#include <core/address.h>

#include <algorithm>
#include <cassert>
#include <cstring>
#include <iostream>
#include <string>

namespace {

std::vector<SegmentInfo> testSegment() {
    SegmentInfo seg;
    seg.Start = 0x00401000;
    seg.Size = 0x10000;
    return {seg};
}

void test_info_store_api() {
    idr::InfoStore store;
    store.resize(16);
    assert(store.get(0) == nullptr);

    idr::InfoRec* rec = store.create(3, static_cast<std::uint8_t>(ikProc));
    assert(rec != nullptr);
    assert(store.get(3) == rec);
    assert(store.countNonNull() == 1);

    rec->setName("UnitA.Foo");
    assert(rec->hasName());
    assert(rec->getName() == "UnitA.Foo");
    assert(rec->sameName("unita.foo"));

    const auto segments = testSegment();
    const std::uint32_t adr = 0x0040100C;
    assert(idr::address::adr2Pos(segments, adr) == 12);
    store.create(12, static_cast<std::uint8_t>(ikData));
    assert(store.getByAddress(adr, segments) != nullptr);
    assert(store.getByAddress(adr, segments)->kind == static_cast<std::uint8_t>(ikData));

    int seen = 0;
    store.forEach([&seen](int pos, idr::InfoRec& item) {
        ++seen;
        assert(pos == 3 || pos == 12);
        (void)item;
    });
    assert(seen == 2);

    auto taken = store.take(3);
    assert(taken != nullptr);
    assert(taken->getName() == "UnitA.Foo");
    assert(store.get(3) == nullptr);
    store.set(3, std::move(taken));
    assert(store.get(3) != nullptr);
}

void test_make_prototype_procedure() {
    idr::InfoRec rec(static_cast<std::uint8_t>(ikProc));
    rec.setName("TForm1.Button1Click");
    rec.procInfo()->flags = 2;  // pascal
    rec.procInfo()->addArg(0x21, 0, 4, "Self", "TForm1");
    rec.procInfo()->addArg(0x21, 4, 4, "Sender", "TObject");

    const idr::IdrString proto =
        rec.makePrototype(0x00402000, true, false, false, true, true);
    assert(proto.find("procedure TForm1.Button1Click") != idr::IdrString::npos);
    assert(proto.find("Self:TForm1") != idr::IdrString::npos);
    assert(proto.find("Sender:TObject") != idr::IdrString::npos);
    assert(proto.find(" pascal;") != idr::IdrString::npos);
    std::cout << "procedure proto: " << proto << '\n';
}

void test_make_prototype_function() {
    idr::InfoRec rec(static_cast<std::uint8_t>(ikFunc));
    rec.setName("Math.Max");
    rec.type = "Integer";
    rec.procInfo()->flags = 3;  // stdcall
    rec.procInfo()->addArg(0x21, 0, 4, "A", "Integer");
    rec.procInfo()->addArg(0x21, 4, 4, "B", "Integer");

    const idr::IdrString proto =
        rec.makePrototype(0x00403000, true, true, false, false, true);
    assert(proto.find("function Max") != idr::IdrString::npos);
    assert(proto.find(":Integer") != idr::IdrString::npos);
    assert(proto.find(" stdcall;") != idr::IdrString::npos);
    std::cout << "function proto: " << proto << '\n';
}

void test_make_prototype_constructor() {
    idr::InfoRec rec(static_cast<std::uint8_t>(ikConstructor));
    rec.setName("TObject.Create");
    rec.procInfo()->flags = PF_METHOD | 2;
    rec.procInfo()->addArg(0x21, 0, 4, "Self", "TObject");
    rec.procInfo()->addArg(0x21, 4, 4, "Hidden", "Pointer");
    rec.procInfo()->addArg(0x21, 8, 4, "InitFlag", "Word");

    const idr::IdrString proto =
        rec.makePrototype(0x00404000, true, false, false, true, false);
    assert(proto.find("constructor TObject.Create") != idr::IdrString::npos);
    assert(proto.find("InitFlag:Word") != idr::IdrString::npos);
    assert(proto.find("Hidden") == idr::IdrString::npos);
    std::cout << "constructor proto: " << proto << '\n';
}

}  // namespace

int main() {
    test_info_store_api();
    test_make_prototype_procedure();
    test_make_prototype_function();
    test_make_prototype_constructor();
    std::cout << "info tests ok\n";
    return 0;
}
