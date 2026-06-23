#pragma once

// Minimal PE32 structures (no Windows headers required).

#include <cstdint>

#pragma pack(push, 1)

namespace idr {
namespace pe {

constexpr std::uint16_t kDosSignature = 0x5A4D;
constexpr std::uint32_t kNtSignature = 0x00004550;
constexpr std::uint16_t kOptionalMagicPe32 = 0x010B;

constexpr int kDirectoryEntryExport = 0;
constexpr int kDirectoryEntryImport = 1;
constexpr int kDirectoryEntryResource = 2;
constexpr int kDirectoryEntryBaseReloc = 5;

struct ImageDosHeader {
    std::uint16_t e_magic{};
    std::uint16_t e_cblp{};
    std::uint16_t e_cp{};
    std::uint16_t e_crlc{};
    std::uint16_t e_cparhdr{};
    std::uint16_t e_minalloc{};
    std::uint16_t e_maxalloc{};
    std::uint16_t e_ss{};
    std::uint16_t e_sp{};
    std::uint16_t e_csum{};
    std::uint16_t e_ip{};
    std::uint16_t e_cs{};
    std::uint16_t e_lfarlc{};
    std::uint16_t e_ovno{};
    std::uint16_t e_res[4]{};
    std::uint16_t e_oemid{};
    std::uint16_t e_oeminfo{};
    std::uint16_t e_res2[10]{};
    std::int32_t e_lfanew{};
};

struct ImageFileHeader {
    std::uint16_t Machine{};
    std::uint16_t NumberOfSections{};
    std::uint32_t TimeDateStamp{};
    std::uint32_t PointerToSymbolTable{};
    std::uint32_t NumberOfSymbols{};
    std::uint16_t SizeOfOptionalHeader{};
    std::uint16_t Characteristics{};
};

struct ImageDataDirectory {
    std::uint32_t VirtualAddress{};
    std::uint32_t Size{};
};

struct ImageOptionalHeader32 {
    std::uint16_t Magic{};
    std::uint8_t MajorLinkerVersion{};
    std::uint8_t MinorLinkerVersion{};
    std::uint32_t SizeOfCode{};
    std::uint32_t SizeOfInitializedData{};
    std::uint32_t SizeOfUninitializedData{};
    std::uint32_t AddressOfEntryPoint{};
    std::uint32_t BaseOfCode{};
    std::uint32_t BaseOfData{};
    std::uint32_t ImageBase{};
    std::uint32_t SectionAlignment{};
    std::uint32_t FileAlignment{};
    std::uint16_t MajorOperatingSystemVersion{};
    std::uint16_t MinorOperatingSystemVersion{};
    std::uint16_t MajorImageVersion{};
    std::uint16_t MinorImageVersion{};
    std::uint16_t MajorSubsystemVersion{};
    std::uint16_t MinorSubsystemVersion{};
    std::uint32_t Win32VersionValue{};
    std::uint32_t SizeOfImage{};
    std::uint32_t SizeOfHeaders{};
    std::uint32_t CheckSum{};
    std::uint16_t Subsystem{};
    std::uint16_t DllCharacteristics{};
    std::uint32_t SizeOfStackReserve{};
    std::uint32_t SizeOfStackCommit{};
    std::uint32_t SizeOfHeapReserve{};
    std::uint32_t SizeOfHeapCommit{};
    std::uint32_t LoaderFlags{};
    std::uint32_t NumberOfRvaAndSizes{};
    ImageDataDirectory DataDirectory[16]{};
};

struct ImageNtHeaders32 {
    std::uint32_t Signature{};
    ImageFileHeader FileHeader{};
    ImageOptionalHeader32 OptionalHeader{};
};

struct ImageSectionHeader {
    std::uint8_t Name[8]{};
    union {
        std::uint32_t PhysicalAddress;
        std::uint32_t VirtualSize;
    } Misc{};
    std::uint32_t VirtualAddress{};
    std::uint32_t SizeOfRawData{};
    std::uint32_t PointerToRawData{};
    std::uint32_t PointerToRelocations{};
    std::uint32_t PointerToLinenumbers{};
    std::uint16_t NumberOfRelocations{};
    std::uint16_t NumberOfLinenumbers{};
    std::uint32_t Characteristics{};
};

struct ImageExportDirectory {
    std::uint32_t Characteristics{};
    std::uint32_t TimeDateStamp{};
    std::uint16_t MajorVersion{};
    std::uint16_t MinorVersion{};
    std::uint32_t Name{};
    std::uint32_t Base{};
    std::uint32_t NumberOfFunctions{};
    std::uint32_t NumberOfNames{};
    std::uint32_t AddressOfFunctions{};
    std::uint32_t AddressOfNames{};
    std::uint32_t AddressOfNameOrdinals{};
};

struct ImageImportDescriptor {
    std::uint32_t OriginalFirstThunk{};
    std::uint32_t TimeDateStamp{};
    std::uint32_t ForwarderChain{};
    std::uint32_t Name{};
    std::uint32_t FirstThunk{};
};

struct ImageResourceDirectory {
    std::uint32_t Characteristics{};
    std::uint32_t TimeDateStamp{};
    std::uint16_t MajorVersion{};
    std::uint16_t MinorVersion{};
    std::uint16_t NumberOfNamedEntries{};
    std::uint16_t NumberOfIdEntries{};
};

struct ImageResourceDirectoryEntry {
    std::uint32_t Name{};
    std::uint32_t OffsetToData{};
};

struct ImageResourceDataEntry {
    std::uint32_t OffsetToData{};
    std::uint32_t Size{};
    std::uint32_t CodePage{};
    std::uint32_t Reserved{};
};

}  // namespace pe
}  // namespace idr

#pragma pack(pop)
