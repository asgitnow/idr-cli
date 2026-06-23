#pragma once

// Flag helpers migrated from Misc.cpp (IsFlagSet / SetFlag / SetFlags / ClearFlag / ClearFlags).

#include <idr/types.h>

#include <cstdint>

namespace idr {
namespace flags {

using FlagWord = std::uint32_t;

inline bool inBounds(int size, int pos) {
    return pos >= 0 && pos < size;
}

// Matches legacy SetFlags: invalid when pos + num >= size.
inline bool inBoundsForSetRange(int size, int pos, int num) {
    return pos >= 0 && num >= 0 && pos + num < size;
}

// Matches legacy ClearFlags: invalid when pos + num > size.
inline bool inBoundsForClearRange(int size, int pos, int num) {
    return pos >= 0 && num >= 0 && pos + num <= size;
}

inline bool isSet(const FlagWord* flags, int size, FlagWord flag, int pos) {
    if (!inBounds(size, pos)) {
        return false;
    }
    return (flags[pos] & flag) != 0;
}

inline void set(FlagWord* flags, int size, FlagWord flag, int pos) {
    if (!inBounds(size, pos)) {
        return;
    }
    flags[pos] |= flag;
}

inline void setRange(FlagWord* flags, int size, FlagWord flag, int pos, int num) {
    if (!inBoundsForSetRange(size, pos, num)) {
        return;
    }
    for (int i = pos; i < pos + num; ++i) {
        flags[i] |= flag;
    }
}

inline void clear(FlagWord* flags, int size, FlagWord flag, int pos) {
    if (!inBounds(size, pos)) {
        return;
    }
    flags[pos] &= ~flag;
}

inline void clearRange(FlagWord* flags, int size, FlagWord flag, int pos, int num) {
    if (!inBoundsForClearRange(size, pos, num)) {
        return;
    }
    for (int i = pos; i < pos + num; ++i) {
        flags[i] &= ~flag;
    }
}

}  // namespace flags
}  // namespace idr
