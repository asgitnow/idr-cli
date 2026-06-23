#include <core/flags.h>

#include <array>
#include <cassert>

int main() {
    std::array<idr::flags::FlagWord, 8> flags{};

    using idr::flags::clear;
    using idr::flags::clearRange;
    using idr::flags::isSet;
    using idr::flags::set;
    using idr::flags::setRange;

    const int size = static_cast<int>(flags.size());

    assert(!isSet(flags.data(), size, cfCode, 0));

    set(flags.data(), size, cfCode, 0);
    assert(isSet(flags.data(), size, cfCode, 0));
    assert(!isSet(flags.data(), size, cfProcStart, 0));

    set(flags.data(), size, cfProcStart | cfPass0, 0);
    assert(isSet(flags.data(), size, cfProcStart, 0));
    assert(isSet(flags.data(), size, cfPass0, 0));

    clear(flags.data(), size, cfPass0, 0);
    assert(isSet(flags.data(), size, cfProcStart, 0));
    assert(!isSet(flags.data(), size, cfPass0, 0));

    setRange(flags.data(), size, cfCode, 2, 3);
    assert(isSet(flags.data(), size, cfCode, 2));
    assert(isSet(flags.data(), size, cfCode, 3));
    assert(isSet(flags.data(), size, cfCode, 4));
    assert(!isSet(flags.data(), size, cfCode, 5));

    clearRange(flags.data(), size, cfCode, 2, 2);
    assert(!isSet(flags.data(), size, cfCode, 2));
    assert(!isSet(flags.data(), size, cfCode, 3));
    assert(isSet(flags.data(), size, cfCode, 4));

    set(flags.data(), size, cfInstruction, -1);
    set(flags.data(), size, cfInstruction, size);
    assert(!isSet(flags.data(), size, cfInstruction, -1));
    assert(!isSet(flags.data(), size, cfInstruction, size));

    return 0;
}
