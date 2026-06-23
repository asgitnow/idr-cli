#include "idr/export.h"

#include "export/idp_serialize.h"

#include <cstdio>
#include <cstring>
#include <vector>

namespace idr {
namespace export_fmt {

namespace {

using analyze::AnalyzeContext;
using idp_detail::IdpReader;
using idp_detail::kIdpMagic;
using idp_detail::kIdpMagicLen;
using idp_detail::kSourceLibrary;
using idp_detail::kUserKnowledgeBase;

constexpr int kMaxItems = 0x10000;

bool readChunkedBytes(IdpReader& reader, std::vector<Byte>* image, std::uint32_t size) {
    image->assign(size, 0);
    std::uint32_t items = size;
    Byte* p = image->data();
    while (items >= static_cast<std::uint32_t>(kMaxItems)) {
        if (!reader.readRaw(p, kMaxItems)) {
            return false;
        }
        p += kMaxItems;
        items -= kMaxItems;
    }
    if (items && !reader.readRaw(p, items)) {
        return false;
    }
    return true;
}

bool readChunkedDwords(IdpReader& reader, std::vector<DWord>* flags, std::uint32_t count) {
    flags->assign(count, cfUndef);
    std::uint32_t items = count;
    DWord* p = flags->data();
    while (items >= static_cast<std::uint32_t>(kMaxItems)) {
        if (!reader.readRaw(p, static_cast<std::size_t>(kMaxItems) * sizeof(DWord))) {
            return false;
        }
        p += kMaxItems;
        items -= kMaxItems;
    }
    if (items && !reader.readRaw(p, static_cast<std::size_t>(items) * sizeof(DWord))) {
        return false;
    }
    return true;
}

bool skipEvents(IdpReader& reader) {
    int evnum = 0;
    if (!reader.readInt32(&evnum) || evnum < 0) {
        return false;
    }
    for (int i = 0; i < evnum; ++i) {
        IdrString tmp;
        if (!reader.readString(&tmp) || !reader.readString(&tmp)) {
            return false;
        }
    }
    return true;
}

bool skipComponents(IdpReader& reader) {
    int cnum = 0;
    if (!reader.readInt32(&cnum) || cnum < 0) {
        return false;
    }
    for (int i = 0; i < cnum; ++i) {
        std::uint8_t inherit = 0;
        std::uint8_t has_glyph = 0;
        IdrString tmp;
        if (!reader.readByte(&inherit) || !reader.readByte(&has_glyph) || !reader.readString(&tmp) ||
            !reader.readString(&tmp) || !skipEvents(reader)) {
            return false;
        }
    }
    return true;
}

bool readForms(IdpReader& reader, std::vector<PeDfmResource>* forms, std::vector<Byte>* blobs) {
    int num = 0;
    if (!reader.readInt32(&num) || num < 0) {
        return false;
    }

    forms->clear();
    blobs->clear();
    std::uint32_t offset = 0;

    for (int n = 0; n < num; ++n) {
        std::uint8_t flags = 0;
        IdrString res_name;
        IdrString name;
        IdrString class_name;
        int size = 0;
        if (!reader.readByte(&flags) || !reader.readString(&res_name) || !reader.readString(&name) ||
            !reader.readString(&class_name) || !reader.readInt32(&size) || size < 0) {
            return false;
        }

        PeDfmResource form{};
        form.name = res_name.empty() ? name : res_name;
        form.type_name = "DFM";
        form.size = static_cast<std::uint32_t>(size);
        form.data_offset = offset;

        if (size > 0) {
            const std::size_t old = blobs->size();
            blobs->resize(old + static_cast<std::size_t>(size));
            if (!reader.readRaw(blobs->data() + old, static_cast<std::size_t>(size))) {
                return false;
            }
            offset += static_cast<std::uint32_t>(size);
        }

        if (!skipEvents(reader) || !skipComponents(reader)) {
            return false;
        }

        forms->push_back(std::move(form));
    }

    return true;
}

}  // namespace

bool peekIdpSummary(const std::string& path, int* delphi_version) {
    if (!delphi_version) {
        return false;
    }

    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) {
        return false;
    }

    char magic[kIdpMagicLen + 1]{};
    bool ok = std::fread(magic, 1, kIdpMagicLen, f) == kIdpMagicLen && std::memcmp(magic, kIdpMagic, kIdpMagicLen) == 0;
    int ver = 0;
    if (ok) {
        ok = std::fread(&ver, sizeof(ver), 1, f) == 1;
    }
    std::fclose(f);

    if (!ok) {
        return false;
    }

    *delphi_version = ver & ~(kUserKnowledgeBase | kSourceLibrary);
    return *delphi_version > 0;
}

bool readIdp(analyze::AnalyzeContext& ctx, const std::string& path, const analyze::AnalyzeLoadOptions& opts) {
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) {
        return false;
    }

    IdpReader reader(f);

    char magic[kIdpMagicLen + 1]{};
    if (!reader.readRaw(magic, kIdpMagicLen) || std::memcmp(magic, kIdpMagic, kIdpMagicLen) != 0) {
        std::fclose(f);
        return false;
    }

    int packed_ver = 0;
    DWord ep = 0;
    DWord image_base = 0;
    DWord image_size = 0;
    DWord total_size = 0;
    DWord code_base = 0;
    DWord code_size = 0;
    DWord code_start = 0;
    DWord data_base = 0;
    DWord data_size = 0;
    DWord data_start = 0;

    if (!reader.readInt32(&packed_ver) || !reader.readDword(&ep) || !reader.readDword(&image_base) ||
        !reader.readDword(&image_size) || !reader.readDword(&total_size) || !reader.readDword(&code_base) ||
        !reader.readDword(&code_size) || !reader.readDword(&code_start) || !reader.readDword(&data_base) ||
        !reader.readDword(&data_size) || !reader.readDword(&data_start)) {
        std::fclose(f);
        return false;
    }

    const int delphi_ver = opts.delphi_version_hint > 0 ? opts.delphi_version_hint
                                                        : (packed_ver & ~(kUserKnowledgeBase | kSourceLibrary));
    if (delphi_ver <= 0 || total_size == 0) {
        std::fclose(f);
        return false;
    }

    int seg_num = 0;
    if (!reader.readInt32(&seg_num) || seg_num < 0) {
        std::fclose(f);
        return false;
    }

    std::vector<SegmentInfo> segments;
    segments.reserve(static_cast<std::size_t>(seg_num));
    for (int i = 0; i < seg_num; ++i) {
        SegmentInfo seg{};
        if (!reader.readDword(&seg.Start) || !reader.readDword(&seg.Size) || !reader.readDword(&seg.Flags) ||
            !reader.readString(&seg.Name)) {
            std::fclose(f);
            return false;
        }
        segments.push_back(std::move(seg));
    }

    std::vector<Byte> image;
    std::vector<DWord> flags;
    if (!readChunkedBytes(reader, &image, total_size) || !readChunkedDwords(reader, &flags, total_size)) {
        std::fclose(f);
        return false;
    }

    int infos_cnt = 0;
    if (!reader.readInt32(&infos_cnt) || infos_cnt < 0) {
        std::fclose(f);
        return false;
    }

    std::vector<std::unique_ptr<InfoRec>> loaded_infos(static_cast<std::size_t>(total_size));
    while (true) {
        int pos = 0;
        if (!reader.readInt32(&pos)) {
            std::fclose(f);
            return false;
        }
        if (pos < 0) {
            break;
        }
        if (static_cast<std::uint32_t>(pos) >= total_size) {
            std::fclose(f);
            return false;
        }
        std::uint8_t kind = 0;
        if (!reader.readByte(&kind)) {
            std::fclose(f);
            return false;
        }
        auto rec = std::make_unique<InfoRec>(kind);
        if (!reader.readInfoRec(kind, rec.get())) {
            std::fclose(f);
            return false;
        }
        loaded_infos[static_cast<std::size_t>(pos)] = std::move(rec);
    }

    int bss_cnt = 0;
    if (!reader.readInt32(&bss_cnt) || bss_cnt < 0) {
        std::fclose(f);
        return false;
    }
    for (int i = 0; i < bss_cnt; ++i) {
        IdrString adr;
        std::uint8_t kind = 0;
        if (!reader.readString(&adr) || !reader.readByte(&kind)) {
            std::fclose(f);
            return false;
        }
        InfoRec tmp(kind);
        if (!reader.readInfoRec(kind, &tmp)) {
            std::fclose(f);
            return false;
        }
    }

    int units_num = 0;
    if (!reader.readInt32(&units_num) || units_num < 0) {
        std::fclose(f);
        return false;
    }

    std::vector<UnitRec> units;
    units.reserve(static_cast<std::size_t>(units_num));
    for (int i = 0; i < units_num; ++i) {
        UnitRec unit{};
        std::uint8_t trivial = 0;
        std::uint8_t trivial_ini = 0;
        std::uint8_t trivial_fin = 0;
        std::uint8_t kb = 0;
        DWord from_adr = 0;
        DWord to_adr = 0;
        DWord finadr = 0;
        DWord iniadr = 0;
        if (!reader.readByte(&trivial) || !reader.readByte(&trivial_ini) || !reader.readByte(&trivial_fin) ||
            !reader.readByte(&kb) || !reader.readDword(&from_adr) || !reader.readDword(&to_adr) ||
            !reader.readDword(&finadr) || !reader.readInt32(&unit.finSize) || !reader.readDword(&iniadr) ||
            !reader.readInt32(&unit.iniSize) || !reader.readInt32(&unit.iniOrder)) {
            std::fclose(f);
            return false;
        }
        unit.trivial = trivial != 0;
        unit.trivialIni = trivial_ini != 0;
        unit.trivialFin = trivial_fin != 0;
        unit.kb = kb != 0;
        unit.fromAdr = static_cast<int>(from_adr);
        unit.toAdr = static_cast<int>(to_adr);
        unit.finadr = static_cast<int>(finadr);
        unit.iniadr = static_cast<int>(iniadr);

        int names_num = 0;
        if (!reader.readInt32(&names_num) || names_num < 0) {
            std::fclose(f);
            return false;
        }
        for (int u = 0; u < names_num; ++u) {
            IdrString name;
            if (!reader.readString(&name)) {
                std::fclose(f);
                return false;
            }
            unit.names.push_back(name);
        }
        units.push_back(std::move(unit));
    }

    if (units_num > 0) {
        int unit_sort_field = 0;
        DWord cur_unit_adr = 0;
        int top_idx = 0;
        int item_idx = 0;
        if (!reader.readInt32(&unit_sort_field) || !reader.readDword(&cur_unit_adr) || !reader.readInt32(&top_idx) ||
            !reader.readInt32(&item_idx)) {
            std::fclose(f);
            return false;
        }
        if (cur_unit_adr != 0) {
            if (!reader.readInt32(&top_idx) || !reader.readInt32(&item_idx)) {
                std::fclose(f);
                return false;
            }
        }
    }

    int types_num = 0;
    if (!reader.readInt32(&types_num) || types_num < 0) {
        std::fclose(f);
        return false;
    }
    for (int i = 0; i < types_num; ++i) {
        std::uint8_t kind = 0;
        DWord adr = 0;
        IdrString name;
        if (!reader.readByte(&kind) || !reader.readDword(&adr) || !reader.readString(&name)) {
            std::fclose(f);
            return false;
        }
    }
    if (types_num > 0) {
        int rtti_sort = 0;
        if (!reader.readInt32(&rtti_sort)) {
            std::fclose(f);
            return false;
        }
    }

    std::vector<PeDfmResource> forms;
    std::vector<Byte> form_blobs;
    if (!readForms(reader, &forms, &form_blobs)) {
        std::fclose(f);
        return false;
    }

    int aliases_num = 0;
    if (!reader.readInt32(&aliases_num) || aliases_num < 0) {
        std::fclose(f);
        return false;
    }
    for (int i = 0; i < aliases_num; ++i) {
        IdrString alias;
        if (!reader.readString(&alias)) {
            std::fclose(f);
            return false;
        }
    }

    int code_history_size = 0;
    int code_history_ptr = 0;
    int code_history_max = 0;
    if (!reader.readInt32(&code_history_size) || !reader.readInt32(&code_history_ptr) ||
        !reader.readInt32(&code_history_max) || code_history_size < 0) {
        std::fclose(f);
        return false;
    }

    struct ProcHistoryRec {
        DWord adr;
        int item_idx;
        int xref_idx;
        int top_idx;
    };
    for (int i = 0; i < code_history_size; ++i) {
        ProcHistoryRec rec{};
        if (!reader.readRaw(&rec, sizeof(rec))) {
            std::fclose(f);
            return false;
        }
    }

    DWord cur_proc_adr = 0;
    int top_idx_code = 0;
    DWord hinstance_var_adr = 0;
    DWord last_tls = 0;
    int reserved = 0;
    int last_res_str_no = 0;
    DWord ctd_reg_adr = 0;
    if (!reader.readDword(&cur_proc_adr) || !reader.readInt32(&top_idx_code) || !reader.readDword(&hinstance_var_adr) ||
        !reader.readDword(&last_tls) || !reader.readInt32(&reserved) || !reader.readInt32(&last_res_str_no) ||
        !reader.readDword(&ctd_reg_adr)) {
        std::fclose(f);
        return false;
    }

    int class_nodes = 0;
    if (!reader.readInt32(&class_nodes) || class_nodes < 0) {
        std::fclose(f);
        return false;
    }
    // Legacy stores total node count for progress, then one recursive root tree.
    if (class_nodes > 0 && !reader.skipTreeNode()) {
        std::fclose(f);
        return false;
    }

    int max_buf_len = 0;
    if (!reader.readInt32(&max_buf_len)) {
        std::fclose(f);
        return false;
    }
    std::fclose(f);

    PeImage pe;
    if (!pe.adoptIdpSnapshot(std::move(image), std::move(segments), std::move(forms), std::move(form_blobs), path,
                             image_base, ep, code_base, code_size, code_start, image_size, total_size)) {
        return false;
    }

    return ctx.restoreFromIdp(std::move(pe), std::move(flags), std::move(loaded_infos), std::move(units), delphi_ver,
                              opts);
}

}  // namespace export_fmt
}  // namespace idr
