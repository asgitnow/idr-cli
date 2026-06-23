#include "idr/pe.h"

#include <core/address.h>

#include "pe/pe_win32.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>

namespace idr {
namespace {

constexpr std::uint32_t kSegmentUnmappedFlag = address::kSegmentUnmappedFlag;
constexpr std::size_t kMaxItems = 0x10000;

std::string sectionName(const pe::ImageSectionHeader& sh) {
    char name[9]{};
    std::memcpy(name, sh.Name, 8);
    return name;
}

int rvaToSectionOffset(const std::vector<SegmentInfo>& segments,
                       std::uint32_t image_base,
                       std::uint32_t rva) {
    const std::uint32_t adr = image_base + rva;
    return address::adr2Pos(segments, adr);
}

bool isFormResourceName(const IdrString& name) {
    if (name.size() < 3) {
        return false;
    }
    if (name.rfind("TF", 0) == 0 || name.rfind("TIDR", 0) == 0) {
        return true;
    }
    return false;
}

IdrString readResourceEntryName(const Byte* rsrc, std::size_t rsrc_size, std::uint32_t entry_ptr) {
    if (entry_ptr + 4 > rsrc_size) {
        return {};
    }
    const std::uint32_t name = *reinterpret_cast<const std::uint32_t*>(rsrc + entry_ptr);
    if (name & 0x80000000U) {
        const std::uint32_t no = name & 0x7FFFFFFFU;
        if (no + 2 > rsrc_size) {
            return {};
        }
        const std::uint16_t len = *reinterpret_cast<const std::uint16_t*>(rsrc + no);
        IdrString out;
        out.reserve(len);
        const auto* w = reinterpret_cast<const char16_t*>(rsrc + no + 2);
        for (std::uint16_t i = 0; i < len; ++i) {
            if (w[i] < 128) {
                out.push_back(static_cast<char>(w[i]));
            }
        }
        return out;
    }
    return std::to_string(name);
}

void walkResourceDirectory(const Byte* rsrc,
                           std::size_t rsrc_size,
                           std::uint32_t rsrc_rva,
                           std::uint32_t dir_off,
                           const std::vector<IdrString>& names,
                           std::vector<PeDfmResource>* forms) {
    if (dir_off + sizeof(pe::ImageResourceDirectory) > rsrc_size) {
        return;
    }
    const auto* dir = reinterpret_cast<const pe::ImageResourceDirectory*>(rsrc + dir_off);
    const int count = dir->NumberOfNamedEntries + dir->NumberOfIdEntries;
    std::uint32_t ent = dir_off + sizeof(pe::ImageResourceDirectory);
    for (int i = 0; i < count; ++i, ent += sizeof(pe::ImageResourceDirectoryEntry)) {
        if (ent + sizeof(pe::ImageResourceDirectoryEntry) > rsrc_size) {
            break;
        }
        const auto* entry = reinterpret_cast<const pe::ImageResourceDirectoryEntry*>(rsrc + ent);
        std::vector<IdrString> path = names;
        path.push_back(readResourceEntryName(rsrc, rsrc_size, ent));

        const std::uint32_t off = entry->OffsetToData;
        if (off & 0x80000000U) {
            walkResourceDirectory(rsrc, rsrc_size, rsrc_rva, off & 0x7FFFFFFFU, path, forms);
            continue;
        }

        if (off + sizeof(pe::ImageResourceDataEntry) > rsrc_size) {
            continue;
        }
        const auto* data_entry = reinterpret_cast<const pe::ImageResourceDataEntry*>(rsrc + off);
        std::uint32_t data_off = data_entry->OffsetToData;
        if (data_off >= rsrc_rva) {
            data_off -= rsrc_rva;
        }
        if (data_off + 4 > rsrc_size) {
            continue;
        }

        const Byte* blob = rsrc + data_off;
        const bool has_tpf0 = data_entry->Size >= 4 && blob[0] == 'T' && blob[1] == 'P' &&
                              blob[2] == 'F' && blob[3] == '0';
        if (path.size() < 2) {
            continue;
        }
        const IdrString& type_name = path[0];
        const IdrString& res_name = path[1];
        const bool rcdata_form = type_name == "10" && isFormResourceName(res_name);
        if (!has_tpf0 && !rcdata_form) {
            continue;
        }

        PeDfmResource form{};
        form.name = res_name;
        form.type_name = type_name;
        form.size = data_entry->Size;
        form.data_offset = data_off;
        forms->push_back(form);
    }
}

}  // namespace

void PeImage::clear() {
    source_path_.clear();
    file_data_.clear();
    image_.clear();
    rsrc_data_.clear();
    segments_.clear();
    exports_.clear();
    imports_.clear();
    import_modules_.clear();
    idp_forms_.clear();
    idp_form_blobs_.clear();
    image_base_ = 0;
    entry_point_ = 0;
    code_base_ = 0;
    code_start_ = 0;
    code_size_ = 0;
    image_size_ = 0;
    total_size_ = 0;
    rsrc_rva_ = 0;
    bcb_ = false;
    code_ = nullptr;
}

bool PeImage::loadFromFile(const IdrString& path, const PeLoadOptions& opts) {
    clear();
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return false;
    }
    in.seekg(0, std::ios::end);
    const std::streamoff size = in.tellg();
    if (size <= 0) {
        return false;
    }
    file_data_.resize(static_cast<std::size_t>(size));
    in.seekg(0, std::ios::beg);
    if (!in.read(reinterpret_cast<char*>(file_data_.data()), size)) {
        clear();
        return false;
    }
    source_path_ = path;
    return loadMappedImage(file_data_, opts);
}

bool PeImage::loadMappedImage(const std::vector<Byte>& file_data, const PeLoadOptions& opts) {
    if (file_data.size() < sizeof(pe::ImageDosHeader)) {
        return false;
    }

    pe::ImageDosHeader dos{};
    std::memcpy(&dos, file_data.data(), sizeof(dos));
    if (dos.e_magic != pe::kDosSignature) {
        return false;
    }
    if (dos.e_lfanew <= 0 ||
        static_cast<std::size_t>(dos.e_lfanew) + sizeof(pe::ImageNtHeaders32) > file_data.size()) {
        return false;
    }

    pe::ImageNtHeaders32 nt{};
    std::memcpy(&nt, file_data.data() + dos.e_lfanew, sizeof(nt));
    if (nt.Signature != pe::kNtSignature ||
        nt.OptionalHeader.Magic != pe::kOptionalMagicPe32) {
        return false;
    }

    const int sections_num = nt.FileHeader.NumberOfSections;
    if (sections_num <= 0) {
        return false;
    }

    const std::size_t sec_off =
        static_cast<std::size_t>(dos.e_lfanew) + sizeof(std::uint32_t) +
        sizeof(pe::ImageFileHeader) + nt.FileHeader.SizeOfOptionalHeader;
    const std::size_t sec_bytes =
        static_cast<std::size_t>(sections_num) * sizeof(pe::ImageSectionHeader);
    if (sec_off + sec_bytes > file_data.size()) {
        return false;
    }

    std::vector<pe::ImageSectionHeader> section_headers(static_cast<std::size_t>(sections_num));
    std::memcpy(section_headers.data(), file_data.data() + sec_off, sec_bytes);

    image_base_ = nt.OptionalHeader.ImageBase;
    image_size_ = nt.OptionalHeader.SizeOfImage;
    entry_point_ = nt.OptionalHeader.AddressOfEntryPoint + image_base_;
    rsrc_rva_ = nt.OptionalHeader.DataDirectory[pe::kDirectoryEntryResource].VirtualAddress;
    const std::uint32_t reloc_va =
        nt.OptionalHeader.DataDirectory[pe::kDirectoryEntryBaseReloc].VirtualAddress;

    segments_.clear();
    total_size_ = 0;

    for (int i = 0; i < sections_num; ++i) {
        SegmentInfo seg{};
        seg.Start = section_headers[static_cast<std::size_t>(i)].VirtualAddress + image_base_;
        seg.Flags = section_headers[static_cast<std::size_t>(i)].Characteristics;

        if (i + 1 < sections_num) {
            seg.Size = section_headers[static_cast<std::size_t>(i + 1)].VirtualAddress -
                       section_headers[static_cast<std::size_t>(i)].VirtualAddress;
        } else {
            seg.Size = section_headers[static_cast<std::size_t>(i)].Misc.VirtualSize;
        }

        const std::uint32_t va = section_headers[static_cast<std::size_t>(i)].VirtualAddress;

        if (!section_headers[static_cast<std::size_t>(i)].SizeOfRawData) {
            seg.Flags |= kSegmentUnmappedFlag;
        } else if (va == rsrc_rva_ || va == reloc_va) {
            seg.Flags |= kSegmentUnmappedFlag;
        } else {
            total_size_ += seg.Size;
        }

        seg.Name = sectionName(section_headers[static_cast<std::size_t>(i)]);
        segments_.push_back(seg);
    }

    image_.assign(total_size_, 0);
    Byte* p = image_.data();
    for (int i = 0; i < sections_num; ++i) {
        const auto& sh = section_headers[static_cast<std::size_t>(i)];
        if (sh.VirtualAddress == rsrc_rva_ || sh.VirtualAddress == reloc_va) {
            continue;
        }
        if (!sh.SizeOfRawData || sh.PointerToRawData == 0) {
            continue;
        }

        Byte* sp = p;
        const std::size_t raw_off = sh.PointerToRawData;
        const std::size_t raw_size = sh.SizeOfRawData;
        if (raw_off + raw_size > file_data.size()) {
            return false;
        }

        std::size_t items = raw_size;
        const Byte* src = file_data.data() + raw_off;
        while (items >= kMaxItems) {
            std::memcpy(p, src, kMaxItems);
            src += kMaxItems;
            p += kMaxItems;
            items -= kMaxItems;
        }
        if (items) {
            std::memcpy(p, src, items);
            p += items;
        }

        if (i + 1 < sections_num) {
            p = sp + (section_headers[static_cast<std::size_t>(i + 1)].VirtualAddress - sh.VirtualAddress);
        }
    }

    for (int i = 0; i < sections_num; ++i) {
        const auto& sh = section_headers[static_cast<std::size_t>(i)];
        if (sh.VirtualAddress == rsrc_rva_ && sh.SizeOfRawData && sh.PointerToRawData) {
            const std::size_t off = sh.PointerToRawData;
            const std::size_t sz = sh.SizeOfRawData;
            if (off + sz <= file_data.size()) {
                rsrc_data_.assign(file_data.begin() + static_cast<std::ptrdiff_t>(off),
                                  file_data.begin() + static_cast<std::ptrdiff_t>(off + sz));
            }
            break;
        }
    }

    code_start_ = 0;
    code_ = image_.data();
    code_base_ = image_base_ + section_headers.front().VirtualAddress;
    code_size_ = total_size_;
    bcb_ = false;

    if (opts.delphi_version_hint != 2 && opts.resolve_delphi_entry) {
        const std::uint32_t eval = evaluateInitTable();
        if (!eval) {
            if (opts.require_init_table) {
                clear();
                return false;
            }
        } else if (!resolveDelphiEntryPoint(nt.OptionalHeader.AddressOfEntryPoint)) {
            if (opts.require_init_table) {
                clear();
                return false;
            }
        }
    }

    if (opts.load_exports) {
        const std::uint32_t exp_rva =
            nt.OptionalHeader.DataDirectory[pe::kDirectoryEntryExport].VirtualAddress;
        if (exp_rva && !loadExports(exp_rva)) {
            return false;
        }
    }

    if (opts.load_imports) {
        const std::uint32_t imp_rva =
            nt.OptionalHeader.DataDirectory[pe::kDirectoryEntryImport].VirtualAddress;
        const std::uint32_t imp_size =
            nt.OptionalHeader.DataDirectory[pe::kDirectoryEntryImport].Size;
        if ((imp_rva || imp_size) && !loadImports(imp_rva, imp_size)) {
            return false;
        }
    }

    return true;
}

bool PeImage::resolveDelphiEntryPoint(std::uint32_t header_ep_rva) {
    const std::uint32_t eval_init = evaluateInitTable();
    if (!eval_init) {
        return true;
    }

    std::uint32_t eval_ep = 0;
    for (std::uint32_t n = 0; n + 5 <= total_size_; ++n) {
        if (image_[n] == 0xB8 &&
            *reinterpret_cast<const std::uint32_t*>(image_.data() + n + 1) == eval_init) {
            eval_ep = n;
            break;
        }
    }

    if (eval_ep) {
        while (eval_ep != 0) {
            if (image_[eval_ep] == 0x55 && image_[eval_ep + 1] == 0x8B && image_[eval_ep + 2] == 0xEC) {
                break;
            }
            --eval_ep;
        }
    }

    const std::uint32_t header_ep = header_ep_rva + image_base_;
    if (eval_ep + code_base_ == header_ep) {
        entry_point_ = header_ep;
        return true;
    }

    if (eval_ep) {
        entry_point_ = eval_ep + code_base_;
    }
    return true;
}

bool PeImage::loadExports(std::uint32_t exp_rva) {
    exports_.clear();
    const int pos = rvaToSectionOffset(segments_, image_base_, exp_rva);
    if (pos < 0) {
        return false;
    }

    pe::ImageExportDirectory exp_dir{};
    std::memcpy(&exp_dir, image_.data() + pos, sizeof(exp_dir));

    const int names_pos = rvaToSectionOffset(segments_, image_base_, exp_dir.AddressOfNames);
    const int funcs_pos = rvaToSectionOffset(segments_, image_base_, exp_dir.AddressOfFunctions);
    const int ords_pos = rvaToSectionOffset(segments_, image_base_, exp_dir.AddressOfNameOrdinals);
    if (names_pos < 0 || funcs_pos < 0 || ords_pos < 0) {
        return false;
    }

    for (std::uint32_t i = 0; i < exp_dir.NumberOfNames; ++i) {
        ExportNameRec rec{};
        const std::uint32_t name_rva =
            *reinterpret_cast<const std::uint32_t*>(image_.data() + names_pos + 4 * i);
        const int name_pos = rvaToSectionOffset(segments_, image_base_, name_rva);
        if (name_pos < 0) {
            continue;
        }
        rec.name = reinterpret_cast<const char*>(image_.data() + name_pos);

        const std::uint16_t ord =
            *reinterpret_cast<const std::uint16_t*>(image_.data() + ords_pos + 2 * i);
        rec.ord = static_cast<Word>(ord + exp_dir.Base);
        rec.address =
            *reinterpret_cast<const std::uint32_t*>(image_.data() + funcs_pos + 4 * ord) +
            image_base_;
        exports_.push_back(rec);
    }

    std::sort(exports_.begin(), exports_.end(),
              [](const ExportNameRec& a, const ExportNameRec& b) { return a.name < b.name; });
    return true;
}

bool PeImage::importsValid(std::uint32_t imp_rva, std::uint32_t imp_size) const {
    if (!imp_rva && !imp_size) {
        return true;
    }

    std::uint32_t entry_rva = imp_rva;
    const std::uint32_t end_rva = imp_rva + imp_size;

    while (true) {
        const int pos = rvaToSectionOffset(segments_, image_base_, entry_rva);
        if (pos < 0) {
            return false;
        }

        pe::ImageImportDescriptor desc{};
        std::memcpy(&desc, image_.data() + pos, sizeof(desc));
        if (!desc.OriginalFirstThunk && !desc.TimeDateStamp && !desc.ForwarderChain &&
            !desc.Name && !desc.FirstThunk) {
            break;
        }

        if (!isValidImageAdr(desc.Name + image_base_)) {
            return false;
        }
        const int name_pos = adr2Pos(desc.Name + image_base_);
        if (name_pos < 0) {
            return false;
        }
        const char* mod_name = reinterpret_cast<const char*>(image_.data() + name_pos);
        const int name_len = static_cast<int>(std::strlen(mod_name));
        if (name_len <= 0 || name_len > 256) {
            return false;
        }

        entry_rva += sizeof(pe::ImageImportDescriptor);
        if (entry_rva >= end_rva) {
            break;
        }
    }
    return true;
}

bool PeImage::loadImports(std::uint32_t imp_rva, std::uint32_t imp_size) {
    imports_.clear();
    import_modules_.clear();
    if (!imp_rva && !imp_size) {
        return true;
    }
    if (!importsValid(imp_rva, imp_size)) {
        return true;
    }

    std::uint32_t entry_rva = imp_rva;
    const std::uint32_t end_rva = imp_rva + imp_size;

    while (true) {
        const int desc_pos = rvaToSectionOffset(segments_, image_base_, entry_rva);
        if (desc_pos < 0) {
            break;
        }

        pe::ImageImportDescriptor desc{};
        std::memcpy(&desc, image_.data() + desc_pos, sizeof(desc));
        if (!desc.OriginalFirstThunk && !desc.TimeDateStamp && !desc.ForwarderChain &&
            !desc.Name && !desc.FirstThunk) {
            break;
        }

        const int mod_pos = adr2Pos(desc.Name + image_base_);
        if (mod_pos < 0) {
            break;
        }
        const IdrString module_name = reinterpret_cast<const char*>(image_.data() + mod_pos);

        IdrString mod_base = module_name;
        const std::size_t dot = mod_base.rfind('.');
        if (dot != IdrString::npos) {
            mod_base = mod_base.substr(0, dot);
        }

        if (std::find(import_modules_.begin(), import_modules_.end(), module_name) ==
            import_modules_.end()) {
            import_modules_.push_back(module_name);
        }

        std::uint32_t lookup_rva =
            desc.OriginalFirstThunk ? desc.OriginalFirstThunk : desc.FirstThunk;
        std::uint32_t thunk_rva = desc.FirstThunk;

        while (true) {
            const int lookup_pos = rvaToSectionOffset(segments_, image_base_, lookup_rva);
            const int thunk_pos = rvaToSectionOffset(segments_, image_base_, thunk_rva);
            if (lookup_pos < 0 || thunk_pos < 0) {
                break;
            }

            const std::uint32_t thunk_value =
                *reinterpret_cast<const std::uint32_t*>(image_.data() + lookup_pos);
            if (!thunk_value) {
                break;
            }

            ImportNameRec rec{};
            rec.module = mod_base;
            rec.address =
                *reinterpret_cast<const std::uint32_t*>(image_.data() + thunk_pos) + image_base_;

            if (thunk_value & 0x80000000) {
                rec.name = std::to_string(thunk_value & 0xFFFF);
            } else {
                const int sym_pos = rvaToSectionOffset(segments_, image_base_, thunk_value);
                if (sym_pos >= 0) {
                    rec.name = reinterpret_cast<const char*>(image_.data() + sym_pos + 2);
                }
            }
            imports_.push_back(rec);

            lookup_rva += 4;
            thunk_rva += 4;
        }

        entry_rva += sizeof(pe::ImageImportDescriptor);
        if (entry_rva >= end_rva) {
            break;
        }
    }

    return true;
}

bool PeImage::isValidImageAdr(std::uint32_t adr) const {
    return adr2Pos(adr) >= 0;
}

int PeImage::adr2Pos(std::uint32_t adr) const {
    return address::adr2Pos(segments_, adr);
}

std::uint32_t PeImage::pos2Adr(int pos) const {
    return address::pos2Adr(segments_, pos);
}

int PeImage::estimateProcSize(std::uint32_t from_adr) const {
    const int from_pos = adr2Pos(from_adr);
    if (from_pos < 0) {
        return 1;
    }
    for (int i = 1; i < 512 && static_cast<std::uint32_t>(from_pos + i) < code_size_; ++i) {
        const Byte b = code_[from_pos + i];
        if (b == 0xC3) {
            return i + 1;
        }
        if (b == 0xC2 && static_cast<std::uint32_t>(from_pos + i + 2) < code_size_) {
            return i + 3;
        }
    }
    return 16;
}

bool PeImage::isExtendedInitTab(std::uint32_t* units_tab) const {
    if (units_tab) {
        *units_tab = 0;
    }

    auto validate = [&](int header_size, bool extended) -> bool {
        for (int i = 0; i < static_cast<int>((total_size_ - 4) & ~3); i += 4) {
            const std::uint32_t init_table =
                *reinterpret_cast<const std::uint32_t*>(image_.data() + i);
            if (init_table != code_base_ + static_cast<std::uint32_t>(i + header_size)) {
                continue;
            }
            const int num = *reinterpret_cast<const int*>(image_.data() + i - 4);
            if (num <= 0 || num > 10000) {
                continue;
            }

            int pos = i + header_size;
            for (int n = 0; n < num; ++n, pos += 8) {
                const std::uint32_t ini_adr =
                    *reinterpret_cast<const std::uint32_t*>(image_.data() + pos);
                if (ini_adr && !isValidImageAdr(ini_adr)) {
                    pos = 0;
                    break;
                }
                const std::uint32_t fin_adr =
                    *reinterpret_cast<const std::uint32_t*>(image_.data() + pos + 4);
                if (fin_adr && !isValidImageAdr(fin_adr)) {
                    pos = 0;
                    break;
                }
            }
            if (pos) {
                if (units_tab) {
                    *units_tab = static_cast<std::uint32_t>(i + header_size);
                }
                return extended;
            }
        }
        return false;
    };

    if (validate(4, false)) {
        return false;
    }
    if (validate(20, true)) {
        return true;
    }
    return false;
}

std::uint32_t PeImage::evaluateInitTable() const {
    int units_pos = 0;
    std::uint32_t max_adr = 0;
    std::uint32_t init_table = 0;
    std::uint32_t result = 0;

    for (int i = 0; i < static_cast<int>((total_size_ - 4) & ~3); i += 4) {
        init_table = result = *reinterpret_cast<const std::uint32_t*>(image_.data() + i);
        if (init_table != code_base_ + static_cast<std::uint32_t>(i + 4)) {
            continue;
        }
        const int num = *reinterpret_cast<const int*>(image_.data() + i - 4);
        if (num <= 0 || num > 10000) {
            continue;
        }

        int pos = units_pos = i + 4;
        for (int n = 0; n < num; ++n, pos += 8) {
            const std::uint32_t ini_adr =
                *reinterpret_cast<const std::uint32_t*>(image_.data() + pos);
            if (ini_adr) {
                if (ini_adr < code_base_ || ini_adr >= code_base_ + total_size_) {
                    units_pos = 0;
                    break;
                }
                if (ini_adr > max_adr) {
                    max_adr = ini_adr;
                }
            }
            const std::uint32_t fin_adr =
                *reinterpret_cast<const std::uint32_t*>(image_.data() + pos + 4);
            if (fin_adr) {
                if (fin_adr < code_base_ || fin_adr >= code_base_ + total_size_) {
                    units_pos = 0;
                    break;
                }
                if (fin_adr > max_adr) {
                    max_adr = fin_adr;
                }
            }
            result += 8;
        }
        if (units_pos) {
            break;
        }
    }

    if (max_adr > result) {
        result = (max_adr + 3) & ~3U;
    }
    if (units_pos) {
        return init_table - 8;
    }

    max_adr = 0;
    for (int i = 0; i < static_cast<int>((total_size_ - 20) & ~3); i += 4) {
        init_table = result = *reinterpret_cast<const std::uint32_t*>(image_.data() + i);
        if (init_table != code_base_ + static_cast<std::uint32_t>(i + 20)) {
            continue;
        }
        const int num = *reinterpret_cast<const int*>(image_.data() + i - 4);
        if (num <= 0 || num > 10000) {
            continue;
        }

        int pos = units_pos = i + 20;
        for (int n = 0; n < num; ++n, pos += 8) {
            const std::uint32_t ini_adr =
                *reinterpret_cast<const std::uint32_t*>(image_.data() + pos);
            if (ini_adr) {
                if (ini_adr < code_base_ || ini_adr >= code_base_ + total_size_) {
                    units_pos = 0;
                    break;
                }
                if (ini_adr > max_adr) {
                    if (*reinterpret_cast<const std::uint32_t*>(image_.data() + adr2Pos(ini_adr))) {
                        max_adr = ini_adr;
                    }
                }
            }
            const std::uint32_t fin_adr =
                *reinterpret_cast<const std::uint32_t*>(image_.data() + pos + 4);
            if (fin_adr) {
                if (fin_adr < code_base_ || fin_adr >= code_base_ + total_size_) {
                    units_pos = 0;
                    break;
                }
                if (fin_adr > max_adr) {
                    if (*reinterpret_cast<const std::uint32_t*>(image_.data() + adr2Pos(fin_adr))) {
                        max_adr = fin_adr;
                    }
                }
            }
            result += 8;
        }
        if (units_pos) {
            break;
        }
    }

    if (max_adr > result) {
        result = (max_adr + 3) & ~3U;
    }
    if (units_pos) {
        return init_table - 24;
    }

    return 0;
}

std::vector<UnitRec> PeImage::getUnits(int delphi_version, const IdrString& dpr_name) const {
    std::vector<UnitRec> units;
    int units_pos = 0;
    int units_num = 0;
    std::uint32_t init_table = 0;

    if (delphi_version >= 2010) {
        for (int i = 0; i < static_cast<int>((total_size_ - 20) & ~3); i += 4) {
            init_table = *reinterpret_cast<const std::uint32_t*>(image_.data() + i);
            if (init_table != code_base_ + static_cast<std::uint32_t>(i + 20)) {
                continue;
            }
            units_num = *reinterpret_cast<const int*>(image_.data() + i - 4);
            if (units_num <= 0 || units_num > 10000) {
                continue;
            }

            int pos = units_pos = i + 20;
            for (int n = 0; n < units_num; ++n, pos += 8) {
                const std::uint32_t ini_adr =
                    *reinterpret_cast<const std::uint32_t*>(image_.data() + pos);
                if (ini_adr && !isValidImageAdr(ini_adr)) {
                    units_pos = 0;
                    break;
                }
                const std::uint32_t fin_adr =
                    *reinterpret_cast<const std::uint32_t*>(image_.data() + pos + 4);
                if (fin_adr && !isValidImageAdr(fin_adr)) {
                    units_pos = 0;
                    break;
                }
            }
            if (units_pos) {
                break;
            }
        }
    } else {
        for (int i = 0; i < static_cast<int>((code_size_ - 4) & ~3); i += 4) {
            init_table = *reinterpret_cast<const std::uint32_t*>(image_.data() + i);
            if (init_table != code_base_ + static_cast<std::uint32_t>(i + 4)) {
                continue;
            }
            units_num = *reinterpret_cast<const int*>(image_.data() + i - 4);
            if (units_num <= 0 || units_num > 10000) {
                continue;
            }

            int pos = units_pos = i + 4;
            for (int n = 0; n < units_num; ++n, pos += 8) {
                const std::uint32_t ini_adr =
                    *reinterpret_cast<const std::uint32_t*>(image_.data() + pos);
                if (ini_adr && !isValidImageAdr(ini_adr)) {
                    units_pos = 0;
                    break;
                }
                const std::uint32_t fin_adr =
                    *reinterpret_cast<const std::uint32_t*>(image_.data() + pos + 4);
                if (fin_adr && !isValidImageAdr(fin_adr)) {
                    units_pos = 0;
                    break;
                }
            }
            if (units_pos) {
                break;
            }
        }
    }

    if (!units_pos) {
        UnitRec rec{};
        rec.fromAdr = static_cast<int>(code_base_);
        rec.toAdr = static_cast<int>(code_base_ + code_size_);
        rec.iniOrder = 1;
        rec.trivialIni = true;
        rec.trivialFin = true;
        if (!dpr_name.empty()) {
            rec.names.push_back(dpr_name);
        }
        units.push_back(rec);
        return units;
    }

    const std::uint32_t units_tab_end = init_table + 8 * static_cast<std::uint32_t>(units_num);
    int no = 1;

    for (int i = 0; i < units_num; ++i, units_pos += 8) {
        const std::uint32_t ini_adr =
            *reinterpret_cast<const std::uint32_t*>(image_.data() + units_pos);
        const std::uint32_t fin_adr =
            *reinterpret_cast<const std::uint32_t*>(image_.data() + units_pos + 4);

        if (!ini_adr && !fin_adr) {
            continue;
        }
        if (ini_adr && *reinterpret_cast<const std::uint32_t*>(image_.data() + adr2Pos(ini_adr)) == 0) {
            continue;
        }
        if (fin_adr && *reinterpret_cast<const std::uint32_t*>(image_.data() + adr2Pos(fin_adr)) == 0) {
            continue;
        }

        bool found = false;
        for (const UnitRec& existing : units) {
            if (existing.iniadr == static_cast<int>(ini_adr) &&
                existing.finadr == static_cast<int>(fin_adr)) {
                found = true;
                break;
            }
        }
        if (found) {
            continue;
        }

        const int ini_proc_size = ini_adr ? estimateProcSize(ini_adr) : 0;
        const int fin_proc_size = fin_adr ? estimateProcSize(fin_adr) : 0;

        std::uint32_t to_adr = 0;
        if (ini_adr && ini_adr < units_tab_end) {
            if (ini_adr >= fin_adr + static_cast<std::uint32_t>(fin_proc_size)) {
                to_adr = (ini_adr + ini_proc_size + 3) & 0xFFFFFFFCU;
            }
            if (fin_adr >= ini_adr + static_cast<std::uint32_t>(ini_proc_size)) {
                to_adr = (fin_adr + fin_proc_size + 3) & 0xFFFFFFFCU;
            }
        } else if (fin_adr) {
            to_adr = (fin_adr + fin_proc_size + 3) & 0xFFFFFFFCU;
        }
        if (!to_adr) {
            if (!units.empty()) {
                continue;
            }
            to_adr = code_base_ + code_size_;
        }

        UnitRec rec{};
        rec.toAdr = static_cast<int>(to_adr);
        rec.iniOrder = no++;
        rec.finadr = static_cast<int>(fin_adr);
        rec.finSize = fin_proc_size;
        rec.iniadr = static_cast<int>(ini_adr);
        rec.iniSize = ini_proc_size;
        rec.trivialIni = ini_proc_size <= 8;
        rec.trivialFin = fin_proc_size <= 46;
        units.push_back(rec);
    }

    std::sort(units.begin(), units.end(),
              [](const UnitRec& a, const UnitRec& b) { return a.toAdr < b.toAdr; });

    int start = static_cast<int>(code_base_);
    for (std::size_t i = 0; i < units.size(); ++i) {
        units[i].fromAdr = start;
        if (units[i].toAdr) {
            start = units[i].toAdr;
        }
        if (units[i].trivialIni && units[i].trivialFin) {
            const int isize = (units[i].iniSize + 3) & 0xFFFFFFFC;
            const int fsize = (units[i].finSize + 3) & 0xFFFFFFFC;
            if (isize + fsize == units[i].toAdr - units[i].fromAdr) {
                units[i].trivial = true;
            }
        }
        if (i + 1 == units.size()) {
            units[i].toAdr = static_cast<int>(init_table);
            if (!dpr_name.empty()) {
                units[i].names.push_back(dpr_name);
            }
        }
    }

    return units;
}

std::vector<UnitRec> PeImage::getUnits2(const IdrString& dpr_name) const {
    (void)dpr_name;
    return {};
}

std::vector<UnitRec> PeImage::getBcbUnits(const IdrString& dpr_name) const {
    (void)dpr_name;
    return {};
}

std::vector<UnitRec> PeImage::loadUnits(int delphi_version, const IdrString& dpr_name) const {
    if (bcb_) {
        auto units = getBcbUnits(dpr_name);
        if (!units.empty()) {
            return units;
        }
    }
    if (delphi_version >= 2010 && isExtendedInitTab(nullptr)) {
        auto units = getUnits2(dpr_name);
        if (!units.empty()) {
            return units;
        }
    }
    return getUnits(delphi_version, dpr_name);
}

std::vector<PeDfmResource> PeImage::enumDfmResources() const {
    if (!idp_forms_.empty()) {
        return idp_forms_;
    }
    std::vector<PeDfmResource> forms;
    if (rsrc_data_.empty()) {
        return forms;
    }

    walkResourceDirectory(rsrc_data_.data(), rsrc_data_.size(), rsrc_rva_, 0, {}, &forms);
    std::sort(forms.begin(), forms.end(),
              [](const PeDfmResource& a, const PeDfmResource& b) { return a.name < b.name; });
    forms.erase(std::unique(forms.begin(), forms.end(),
                            [](const PeDfmResource& a, const PeDfmResource& b) {
                                return a.name == b.name;
                            }),
                forms.end());
    return forms;
}

std::vector<Byte> PeImage::readDfmBlob(const PeDfmResource& form) const {
    if (!idp_forms_.empty()) {
        if (form.data_offset == 0 || form.size == 0 || idp_form_blobs_.empty()) {
            return {};
        }
        if (form.data_offset + form.size > idp_form_blobs_.size()) {
            return {};
        }
        return std::vector<Byte>(
            idp_form_blobs_.begin() + static_cast<std::ptrdiff_t>(form.data_offset),
            idp_form_blobs_.begin() + static_cast<std::ptrdiff_t>(form.data_offset + form.size));
    }
    if (form.data_offset == 0 || form.size == 0 || rsrc_data_.empty()) {
        return {};
    }
    if (form.data_offset + form.size > rsrc_data_.size()) {
        return {};
    }
    return std::vector<Byte>(rsrc_data_.begin() + static_cast<std::ptrdiff_t>(form.data_offset),
                             rsrc_data_.begin() + static_cast<std::ptrdiff_t>(form.data_offset + form.size));
}

bool PeImage::adoptIdpSnapshot(std::vector<Byte> image,
                               std::vector<SegmentInfo> segments,
                               std::vector<PeDfmResource> forms,
                               std::vector<Byte> form_blobs,
                               IdrString source_path,
                               std::uint32_t image_base,
                               std::uint32_t entry_point,
                               std::uint32_t code_base,
                               std::uint32_t code_size,
                               std::uint32_t code_start,
                               std::uint32_t image_size,
                               std::uint32_t total_size) {
    clear();
    if (image.empty() || total_size == 0 || image.size() != total_size) {
        return false;
    }

    source_path_ = std::move(source_path);
    image_ = std::move(image);
    segments_ = std::move(segments);
    idp_forms_ = std::move(forms);
    idp_form_blobs_ = std::move(form_blobs);

    image_base_ = image_base;
    entry_point_ = entry_point;
    code_base_ = code_base;
    code_start_ = code_start;
    code_size_ = code_size ? code_size : total_size;
    image_size_ = image_size ? image_size : total_size;
    total_size_ = total_size;
    code_ = image_.data() + code_start_;
    return code_ != nullptr;
}

}  // namespace idr
