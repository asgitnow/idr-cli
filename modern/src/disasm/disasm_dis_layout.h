#pragma once

// Win32/dis.dll backend only (disasm_win32.cpp).
// Analyze, decompile, and export use DisInfo from MDisasm::Disassemble(); they must not
// include or read these Borland DIS object offsets.

#include <cstdint>
#include <cstring>

namespace idr {
namespace disasm {
namespace detail {

// DIS object field offsets (from legacy Disasm.cpp inline asm).
constexpr std::uintptr_t kOffFlag08 = 0x08;
constexpr std::uintptr_t kOffField28 = 0x28;
constexpr std::uintptr_t kOffField2C = 0x2C;
constexpr std::uintptr_t kOffInstrLen = 0x38;
constexpr std::uintptr_t kOffInstrBytes = 0x3C;
constexpr std::uintptr_t kOffAddrSize = 0x50;
constexpr std::uintptr_t kOffOperandSize = 0x51;
constexpr std::uintptr_t kOffSegPrefix = 0x52;
constexpr std::uintptr_t kOffRepPrefix = 0x53;
constexpr std::uintptr_t kOffCopRel = 0x58;
constexpr std::uintptr_t kOffPostByteRel = 0x5C;
constexpr std::uintptr_t kOffDataRel = 0x64;
constexpr std::uintptr_t kOffAddrKind = 0x68;
constexpr std::uintptr_t kOffFmtRel = 0x4C;
constexpr std::uintptr_t kVtableDisassemble = 0x18;

inline char* disBase(void* dis) {
    return static_cast<char*>(dis);
}

inline std::uint8_t disReadU8(void* dis, std::uintptr_t offset) {
    return static_cast<std::uint8_t>(disBase(dis)[offset]);
}

inline std::uint32_t disReadU32(void* dis, std::uintptr_t offset) {
    std::uint32_t value = 0;
    std::memcpy(&value, disBase(dis) + offset, sizeof(value));
    return value;
}

inline void disWriteU8(void* dis, std::uintptr_t offset, std::uint8_t value) {
    disBase(dis)[offset] = static_cast<char>(value);
}

inline void disWriteU32(void* dis, std::uintptr_t offset, std::uint32_t value) {
    std::memcpy(disBase(dis) + offset, &value, sizeof(value));
}

inline std::int32_t disReadRel32(void* dis, std::uintptr_t offset) {
    std::int32_t value = 0;
    std::memcpy(&value, disBase(dis) + offset, sizeof(value));
    return value;
}

inline std::uint8_t disReadViaRel(void* dis, std::uintptr_t relFieldOffset, std::uintptr_t tailOffset) {
    const auto rel = disReadRel32(dis, relFieldOffset);
    return static_cast<std::uint8_t>(disBase(dis)[rel + tailOffset]);
}

inline std::uint16_t disReadU16ViaRel(void* dis, std::uintptr_t relFieldOffset, std::uintptr_t tailOffset) {
    const auto rel = disReadRel32(dis, relFieldOffset);
    std::uint16_t value = 0;
    std::memcpy(&value, disBase(dis) + rel + tailOffset, sizeof(value));
    return value;
}

inline std::uint32_t disReadU32ViaRel(void* dis, std::uintptr_t relFieldOffset, std::uintptr_t tailOffset) {
    const auto rel = disReadRel32(dis, relFieldOffset);
    std::uint32_t value = 0;
    std::memcpy(&value, disBase(dis) + rel + tailOffset, sizeof(value));
    return value;
}

inline void disWriteU8ViaRel(void* dis, std::uintptr_t relFieldOffset, std::uintptr_t tailOffset, std::uint8_t value) {
    const auto rel = disReadRel32(dis, relFieldOffset);
    disBase(dis)[rel + tailOffset] = static_cast<char>(value);
}

inline void disWriteU32ViaRel(void* dis, std::uintptr_t relFieldOffset, std::uintptr_t tailOffset, std::uint32_t value) {
    const auto rel = disReadRel32(dis, relFieldOffset);
    std::memcpy(disBase(dis) + rel + tailOffset, &value, sizeof(value));
}

inline void disWriteU16ViaRel(void* dis, std::uintptr_t relFieldOffset, std::uintptr_t tailOffset, std::uint16_t value) {
    const auto rel = disReadRel32(dis, relFieldOffset);
    std::memcpy(disBase(dis) + rel + tailOffset, &value, sizeof(value));
}

// Field at 0x4C holds an absolute pointer to the format table (legacy Disasm.cpp asm),
// not a byte offset from the DIS object base.
inline char* disFmtStructPtr(void* dis) {
    const std::uint32_t ptr = disReadU32(dis, kOffFmtRel);
    return reinterpret_cast<char*>(static_cast<std::uintptr_t>(ptr));
}

inline char* disOpNamePtr(void* dis) {
    char* fmt = disFmtStructPtr(dis);
    if (!fmt) {
        return nullptr;
    }
    auto** slot = reinterpret_cast<char**>(fmt);
    return slot ? *slot : nullptr;
}

inline char* disArgInfoPtr(void* dis) {
    char* fmt = disFmtStructPtr(dis);
    if (!fmt) {
        return nullptr;
    }
    auto* slot = reinterpret_cast<char**>(fmt + 4);
    return (slot && *slot) ? (*slot + 9) : nullptr;
}

inline std::uint32_t disFmtSecondFieldPtr(void* dis) {
    char* fmt = disFmtStructPtr(dis);
    if (!fmt) {
        return 0;
    }
    auto* slot = reinterpret_cast<char**>(fmt + 4);
    return slot ? static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(*slot)) : 0;
}

#if defined(_WIN32) && defined(_M_IX86)
using DisDisassembleFn = int(__thiscall*)(void* self, std::uint32_t addrLow, std::uint32_t addrHigh,
                                          const std::uint8_t* from, int maxLen);

inline DisDisassembleFn disVtableDisassemble(void* dis) {
    auto** vtable = *reinterpret_cast<void***>(dis);
    return reinterpret_cast<DisDisassembleFn>(vtable[kVtableDisassemble / sizeof(void*)]);
}
#endif

}  // namespace detail
}  // namespace disasm
}  // namespace idr
