#include "idr/export.h"

#include "export/idp_serialize.h"

#include "analyze/analyze_util.h"
#include "core/address.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace idr {
namespace export_fmt {

namespace {

using analyze::AnalyzeContext;
using idp_detail::IdpWriteCtx;
using idp_detail::writeByte;
using idp_detail::writeDword;
using idp_detail::writeInfoRec;
using idp_detail::writeInt32;
using idp_detail::writeRaw;
using idp_detail::writeString;

constexpr int kMaxItems = 0x10000;

using idp_detail::kIdpMagic;
using idp_detail::kIdpMagicLen;

using analyze::queryClassSize;
using analyze::queryClsName;
using analyze::queryParentAdr;
using address::val2Str1;
using address::val2Str8;

std::string classTreeNodeText(const AnalyzeContext& ctx, DWord class_adr) {
    const IdrString name = queryClsName(ctx, class_adr);
    if (name.empty()) {
        return {};
    }
    int size = queryClassSize(ctx, class_adr);
    if (ctx.delphiVersion() >= 2009) {
        size += 4;
    }
    return name + " #" + val2Str8(class_adr) + " Sz=" + val2Str1(static_cast<DWord>(size));
}

int classInheritanceDepth(const AnalyzeContext& ctx, DWord class_adr) {
    int depth = 0;
    DWord adr = class_adr;
    while (depth < 64) {
        const DWord parent = queryParentAdr(ctx, adr);
        if (!parent || !ctx.isValidImageAdr(parent)) {
            break;
        }
        ++depth;
        adr = parent;
    }
    return depth;
}

struct ClassTreePending {
    DWord class_adr = 0;
    std::string text;
    std::string parent_text;
    int depth = 0;
};

struct FlatIdpTreeNode {
    std::string text;
    std::vector<std::size_t> child_indices;
};

struct FlatIdpTree {
    std::vector<FlatIdpTreeNode> nodes;

    FlatIdpTree() { nodes.emplace_back(); }

    std::size_t addNode(const std::string& text, std::size_t parent_index) {
        const std::size_t index = nodes.size();
        nodes.push_back({text, {}});
        nodes[parent_index].child_indices.push_back(index);
        return index;
    }
};

int countFlatIdpTreeNodes(const FlatIdpTree& tree, std::size_t index) {
    int count = 1;
    for (std::size_t child : tree.nodes[index].child_indices) {
        count += countFlatIdpTreeNodes(tree, child);
    }
    return count;
}

bool writeFlatIdpTreeNode(FILE* out, const FlatIdpTree& tree, std::size_t index, IdpWriteCtx* wctx) {
    const FlatIdpTreeNode& node = tree.nodes[index];
    const int child_count = static_cast<int>(node.child_indices.size());
    if (!writeInt32(out, child_count)) {
        return false;
    }
    if (!writeString(out, node.text, wctx)) {
        return false;
    }
    for (std::size_t child : node.child_indices) {
        if (!writeFlatIdpTreeNode(out, tree, child, wctx)) {
            return false;
        }
    }
    return true;
}

FlatIdpTree buildFlatClassTree(const AnalyzeContext& ctx) {
    std::vector<ClassTreePending> pending;
    ctx.infos().forEach([&](int pos, const InfoRec& info) {
        if (info.kind != ikVMT) {
            return;
        }
        const DWord class_adr = *reinterpret_cast<const DWord*>(ctx.code() + pos);
        if (!ctx.isValidImageAdr(class_adr)) {
            return;
        }
        const std::string text = classTreeNodeText(ctx, class_adr);
        if (text.empty()) {
            return;
        }
        ClassTreePending entry{};
        entry.class_adr = class_adr;
        entry.text = text;
        entry.depth = classInheritanceDepth(ctx, class_adr);
        const DWord parent_adr = queryParentAdr(ctx, class_adr);
        if (parent_adr && ctx.isValidImageAdr(parent_adr)) {
            entry.parent_text = classTreeNodeText(ctx, parent_adr);
        }
        pending.push_back(std::move(entry));
    });

    std::sort(pending.begin(), pending.end(), [](const ClassTreePending& a, const ClassTreePending& b) {
        if (a.depth != b.depth) {
            return a.depth < b.depth;
        }
        return a.class_adr < b.class_adr;
    });

    FlatIdpTree tree;
    std::map<std::string, std::size_t> located;
    for (const ClassTreePending& entry : pending) {
        std::size_t parent_index = 0;
        if (!entry.parent_text.empty()) {
            const auto parent_it = located.find(entry.parent_text);
            if (parent_it != located.end()) {
                parent_index = parent_it->second;
            }
        }
        const std::size_t index = tree.addNode(entry.text, parent_index);
        located[entry.text] = index;
    }

    return tree;
}

bool writeClassTree(const AnalyzeContext& ctx, FILE* out, IdpWriteCtx* wctx) {
    const FlatIdpTree tree = buildFlatClassTree(ctx);
    const int class_nodes = countFlatIdpTreeNodes(tree, 0);
    if (!writeInt32(out, class_nodes)) {
        return false;
    }
    if (class_nodes == 0) {
        return true;
    }
    return writeFlatIdpTreeNode(out, tree, 0, wctx);
}

std::string parseDfmClassName(const std::vector<Byte>& data) {
    if (data.size() < 8) {
        return {};
    }
    const bool text_dfm = data[0] == 'T' && data[1] == 'P' && data[2] == 'F' && data[3] == '0';
    if (!text_dfm) {
        return {};
    }

    const std::string text(reinterpret_cast<const char*>(data.data()), data.size());
    const auto colon = text.find(':');
    if (colon == std::string::npos) {
        return {};
    }
    std::size_t start = colon + 1;
    while (start < text.size() && std::isspace(static_cast<unsigned char>(text[start]))) {
        ++start;
    }
    std::size_t end = start;
    while (end < text.size() && !std::isspace(static_cast<unsigned char>(text[end]))) {
        ++end;
    }
    return text.substr(start, end - start);
}

bool writeChunkedBytes(FILE* out, const Byte* data, std::uint32_t size) {
    std::uint32_t items = size;
    const Byte* p = data;
    while (items >= static_cast<std::uint32_t>(kMaxItems)) {
        if (!writeRaw(out, p, kMaxItems)) {
            return false;
        }
        p += kMaxItems;
        items -= kMaxItems;
    }
    if (items && !writeRaw(out, p, items)) {
        return false;
    }
    return true;
}

bool writeChunkedDwords(FILE* out, const DWord* data, std::uint32_t count) {
    std::uint32_t items = count;
    const DWord* p = data;
    while (items >= static_cast<std::uint32_t>(kMaxItems)) {
        if (!writeRaw(out, p, static_cast<std::size_t>(kMaxItems) * sizeof(DWord))) {
            return false;
        }
        p += kMaxItems;
        items -= kMaxItems;
    }
    if (items && !writeRaw(out, p, static_cast<std::size_t>(items) * sizeof(DWord))) {
        return false;
    }
    return true;
}

bool writeForms(AnalyzeContext& ctx, FILE* out, IdpWriteCtx* wctx) {
    const std::vector<PeDfmResource> forms = ctx.pe().enumDfmResources();
    const int num = static_cast<int>(forms.size());
    if (!writeInt32(out, num)) {
        return false;
    }

    for (const PeDfmResource& form : forms) {
        const std::vector<Byte> blob = ctx.pe().readDfmBlob(form);
        const std::string class_name = parseDfmClassName(blob);
        const std::uint8_t flags = 0;

        if (!writeByte(out, flags)) {
            return false;
        }
        if (!writeString(out, form.name, wctx)) {
            return false;
        }
        if (!writeString(out, form.name, wctx)) {
            return false;
        }
        if (!writeString(out, class_name, wctx)) {
            return false;
        }

        const int size = static_cast<int>(blob.size());
        if (!writeInt32(out, size)) {
            return false;
        }
        if (size > 0 && !writeRaw(out, blob.data(), static_cast<std::size_t>(size))) {
            return false;
        }

        const int evnum = 0;
        if (!writeInt32(out, evnum)) {
            return false;
        }

        const int cnum = 0;
        if (!writeInt32(out, cnum)) {
            return false;
        }
    }

    return true;
}

bool isValidRttiName(const Byte* code, int len, int pos) {
    if (len <= 0 || len > 255) {
        return false;
    }
    for (int i = 0; i < len; ++i) {
        const char c = static_cast<char>(code[pos + 6 + i]);
        if (c < ' ' || c > '~') {
            return false;
        }
    }
    return true;
}

bool tryReadRttiType(const AnalyzeContext& ctx, int pos, TypeRec* out) {
    if (!ctx.isFlagSet(cfRTTI, pos)) {
        return false;
    }

    const DWord adr_ptr = *reinterpret_cast<const DWord*>(ctx.code() + pos);
    if (!ctx.isValidImageAdr(adr_ptr) || adr_ptr != ctx.pos2Adr(pos) + 4) {
        return false;
    }

    const Byte type_kind = ctx.code()[pos + 4];
    if (type_kind == ikUnknown || type_kind > ikProcedure) {
        return false;
    }

    const Byte len = ctx.code()[pos + 5];
    if (!isValidRttiName(ctx.code(), len, pos)) {
        return false;
    }

    out->kind = type_kind;
    out->adr = ctx.pos2Adr(pos);
    out->name.assign(reinterpret_cast<const char*>(ctx.code() + pos + 6), static_cast<std::size_t>(len));
    return true;
}

bool writeTypes(const std::vector<TypeRec>& types, FILE* out, IdpWriteCtx* wctx) {
    const int types_num = static_cast<int>(types.size());
    if (!writeInt32(out, types_num)) {
        return false;
    }

    for (const TypeRec& rec : types) {
        if (!writeByte(out, rec.kind) || !writeDword(out, rec.adr) || !writeString(out, rec.name, wctx)) {
            return false;
        }
    }

    if (types_num > 0) {
        const int rtti_sort_field = 0;  // by address (legacy default)
        if (!writeInt32(out, rtti_sort_field)) {
            return false;
        }
    }

    return true;
}

}  // namespace

int collectIdpTypes(const AnalyzeContext& ctx, std::vector<TypeRec>* out) {
    if (!out) {
        return 0;
    }

    out->clear();
    std::set<DWord> seen;

    const int total = static_cast<int>(ctx.totalSize());
    for (int pos = 0; pos < total; ++pos) {
        TypeRec rec{};
        if (tryReadRttiType(ctx, pos, &rec)) {
            if (seen.insert(rec.adr).second) {
                out->push_back(std::move(rec));
            }
        }
    }

    ctx.infos().forEach([&](int pos, const InfoRec& info) {
        if (info.kind != ikVMT || !info.hasName()) {
            return;
        }
        const DWord adr = ctx.pos2Adr(pos);
        if (!seen.insert(adr).second) {
            return;
        }
        TypeRec rec{};
        rec.kind = ikVMT;
        rec.adr = adr;
        rec.name = info.getName();
        out->push_back(std::move(rec));
    });

    std::sort(out->begin(), out->end(), [](const TypeRec& a, const TypeRec& b) {
        if (a.adr != b.adr) {
            return a.adr < b.adr;
        }
        return a.kind < b.kind;
    });

    return static_cast<int>(out->size());
}

int countIdpClassTreeNodes(const AnalyzeContext& ctx) {
    const FlatIdpTree tree = buildFlatClassTree(ctx);
    return countFlatIdpTreeNodes(tree, 0);
}

bool writeIdp(analyze::AnalyzeContext& ctx, const std::string& path) {
    FILE* out = std::fopen(path.c_str(), "wb");
    if (!out) {
        std::fprintf(stderr, "ERROR: writeIdp: cannot open output file\n");
        return false;
    }

    IdpWriteCtx wctx{};
    const PeImage& pe = ctx.pe();
    const DWord ep = pe.entryPoint();
    const DWord image_base = pe.imageBase();
    const DWord image_size = pe.imageSize() ? pe.imageSize() : pe.totalSize();
    const DWord total_size = pe.totalSize();
    const DWord code_base = pe.codeBase();
    const DWord code_size = pe.codeSize();
    const DWord code_start = pe.codeStart();
    const DWord data_base = 0;
    const DWord data_size = 0;
    const DWord data_start = 0;
    const int delphi_ver = ctx.delphiVersion();

    auto fail = [&](const char* stage) {
        std::fprintf(stderr, "ERROR: writeIdp failed at: %s\n", stage);
        std::fclose(out);
        std::remove(path.c_str());
        return false;
    };

    if (!writeRaw(out, kIdpMagic, kIdpMagicLen) || !writeInt32(out, delphi_ver) || !writeDword(out, ep) ||
        !writeDword(out, image_base) || !writeDword(out, image_size) || !writeDword(out, total_size) ||
        !writeDword(out, code_base) || !writeDword(out, code_size) || !writeDword(out, code_start) ||
        !writeDword(out, data_base) || !writeDword(out, data_size) || !writeDword(out, data_start)) {
        return fail("header");
    }

    const std::vector<SegmentInfo>& segments = pe.segments();
    const int seg_num = static_cast<int>(segments.size());
    if (!writeInt32(out, seg_num)) {
        return fail("segments count");
    }
    for (const SegmentInfo& seg : segments) {
        if (!writeDword(out, seg.Start) || !writeDword(out, seg.Size) || !writeDword(out, seg.Flags) ||
            !writeString(out, seg.Name, &wctx)) {
            return fail("segments");
        }
    }

    if (!writeChunkedBytes(out, pe.image(), total_size)) {
        return fail("image");
    }
    if (!writeChunkedDwords(out, ctx.flags(), total_size)) {
        return fail("flags");
    }

    const int infos_cnt = ctx.infos().countNonNull();
    if (!writeInt32(out, infos_cnt)) {
        return fail("infos count");
    }

    for (int pos = 0; pos < static_cast<int>(total_size); ++pos) {
        const InfoRec* rec = ctx.infos().get(pos);
        if (!rec) {
            continue;
        }
        if (!writeInt32(out, pos) || !writeByte(out, rec->kind) ||
            !writeInfoRec(out, *const_cast<InfoRec*>(rec), &wctx)) {
            std::fprintf(stderr, "ERROR: writeIdp failed at: infos (pos=%d kind=%u)\n", pos,
                         static_cast<unsigned>(rec->kind));
            return fail("infos");
        }
    }

    const int end_pos = -1;
    if (!writeInt32(out, end_pos)) {
        return fail("infos terminator");
    }

    const int bss_cnt = 0;
    if (!writeInt32(out, bss_cnt)) {
        return fail("bss");
    }

    const int units_num = ctx.unitsNum();
    if (!writeInt32(out, units_num)) {
        return fail("units count");
    }
    for (const UnitRec& unit : ctx.units()) {
        const std::uint8_t trivial = unit.trivial ? 1u : 0u;
        const std::uint8_t trivial_ini = unit.trivialIni ? 1u : 0u;
        const std::uint8_t trivial_fin = unit.trivialFin ? 1u : 0u;
        const std::uint8_t kb = unit.kb ? 1u : 0u;
        if (!writeByte(out, trivial) || !writeByte(out, trivial_ini) || !writeByte(out, trivial_fin) ||
            !writeByte(out, kb) || !writeDword(out, static_cast<DWord>(unit.fromAdr)) ||
            !writeDword(out, static_cast<DWord>(unit.toAdr)) || !writeDword(out, static_cast<DWord>(unit.finadr)) ||
            !writeInt32(out, unit.finSize) || !writeDword(out, static_cast<DWord>(unit.iniadr)) ||
            !writeInt32(out, unit.iniSize) || !writeInt32(out, unit.iniOrder)) {
            return fail("units");
        }

        const int names_num = static_cast<int>(unit.names.size());
        if (!writeInt32(out, names_num)) {
            return fail("units names count");
        }
        for (const std::string& name : unit.names) {
            if (!writeString(out, name, &wctx)) {
                return fail("units names");
            }
        }
    }

    if (units_num > 0) {
        const int unit_sort_field = 0;
        const DWord cur_unit_adr = 0;
        const int top_idx = 0;
        const int item_idx = -1;
        if (!writeInt32(out, unit_sort_field) || !writeDword(out, cur_unit_adr) || !writeInt32(out, top_idx) ||
            !writeInt32(out, item_idx)) {
            return fail("units sort");
        }
    }

    std::vector<TypeRec> types;
    collectIdpTypes(ctx, &types);
    if (!writeTypes(types, out, &wctx)) {
        return fail("types");
    }
    if (!writeForms(ctx, out, &wctx)) {
        return fail("forms");
    }

    const int aliases_num = 0;
    if (!writeInt32(out, aliases_num)) {
        return fail("aliases");
    }

    const int code_history_size = 0;
    const int code_history_ptr = 0;
    const int code_history_max = 0;
    if (!writeInt32(out, code_history_size) || !writeInt32(out, code_history_ptr) ||
        !writeInt32(out, code_history_max)) {
        return fail("code history");
    }

    const DWord cur_proc_adr = 0;
    const int top_idx_code = 0;
    if (!writeDword(out, cur_proc_adr) || !writeInt32(out, top_idx_code)) {
        return fail("code tree");
    }

    const DWord hinstance_var_adr = 0;
    const DWord last_tls = 0;
    const int reserved = 0;
    const int last_res_str_no = 0;
    const DWord ctd_reg_adr = 0;
    if (!writeDword(out, hinstance_var_adr) || !writeDword(out, last_tls) || !writeInt32(out, reserved) ||
        !writeInt32(out, last_res_str_no) || !writeDword(out, ctd_reg_adr)) {
        return fail("footer");
    }

    if (!writeClassTree(ctx, out, &wctx)) {
        return fail("class tree");
    }

    if (wctx.max_buf_len < 256) {
        wctx.max_buf_len = 256;
    }
    if (!writeInt32(out, wctx.max_buf_len)) {
        return fail("max_buf_len");
    }

    std::fclose(out);
    return true;
}

}  // namespace export_fmt
}  // namespace idr
