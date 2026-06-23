#include "export/idp_serialize.h"

#include <cstdint>
#include <cstring>

namespace idr {
namespace export_fmt {
namespace idp_detail {

namespace {

void trackLen(IdpWriteCtx* ctx, int len) {
    if (ctx && len > ctx->max_buf_len) {
        ctx->max_buf_len = len;
    }
}

}  // namespace

const char kIdpMagic[kIdpMagicLen + 1] = "IDR proj v.3";

IdpReader::IdpReader(FILE* file) : file_(file) {}

bool IdpReader::readRaw(void* dst, std::size_t size) {
    return std::fread(dst, 1, size, file_) == size;
}

bool IdpReader::readInt32(int* value) {
    return readRaw(value, sizeof(*value));
}

bool IdpReader::readDword(std::uint32_t* value) {
    return readRaw(value, sizeof(*value));
}

bool IdpReader::readByte(std::uint8_t* value) {
    return readRaw(value, sizeof(*value));
}

bool IdpReader::readString(IdrString* value) {
    int len = 0;
    if (!readInt32(&len) || len < 0) {
        return false;
    }
    if (len > max_buf_len_) {
        max_buf_len_ = len;
    }
    if (len == 0) {
        value->clear();
        return true;
    }
    buf_.resize(static_cast<std::size_t>(len));
    if (!readRaw(buf_.data(), static_cast<std::size_t>(len))) {
        return false;
    }
    *value = IdrString(buf_.data(), static_cast<std::size_t>(len));
    return true;
}

bool IdpReader::readInfoRec(std::uint8_t kind, InfoRec* rec) {
    if (!readInt32(&rec->kb_idx)) {
        return false;
    }

    IdrString name;
    if (!readString(&name)) {
        return false;
    }
    rec->setName(name);

    if (!readString(&rec->type)) {
        return false;
    }

    std::uint32_t picode_present = 0;
    if (!readDword(&picode_present)) {
        return false;
    }
    if (picode_present) {
        rec->picode = std::make_unique<Picode>();
        if (!readByte(&rec->picode->op)) {
            return false;
        }
        if (rec->picode->op == OP_CALL) {
            if (!readDword(&rec->picode->ofs.address)) {
                return false;
            }
        } else {
            if (!readInt32(&rec->picode->ofs.offset)) {
                return false;
            }
        }
        if (!readString(&rec->picode->name)) {
            return false;
        }
    }

    int num = 0;
    if (!readInt32(&num) || num < 0) {
        return false;
    }
    rec->xrefs.clear();
    std::uint32_t prev_key = 0;
    for (int m = 0; m < num; ++m) {
        XrefRec xref{};
        std::uint8_t type = 0;
        if (!readByte(&type)) {
            return false;
        }
        xref.type = static_cast<char>(type);
        if (!readDword(&xref.adr) || !readInt32(&xref.offset)) {
            return false;
        }
        const std::uint32_t key = xref.adr + static_cast<std::uint32_t>(xref.offset);
        if (m == 0 || key != prev_key) {
            rec->xrefs.push_back(xref);
            prev_key = key;
        }
    }

    if (kind == ikResString) {
        if (!rec->rs_info) {
            rec->rs_info = std::make_unique<InfoResStringInfo>();
        }
        return readString(&rec->rs_info->value);
    }

    if (kind == ikVMT) {
        if (!rec->vmt_info) {
            rec->vmt_info = std::make_unique<InfoVmtInfo>();
        }
        InfoVmtInfo* vmt = rec->vmt_info.get();

        if (!readInt32(&num) || num < 0) {
            return false;
        }
        vmt->interfaces.clear();
        for (int m = 0; m < num; ++m) {
            IdrString iface;
            if (!readString(&iface)) {
                return false;
            }
            vmt->interfaces.push_back(std::move(iface));
        }

        if (!readInt32(&num) || num < 0) {
            return false;
        }
        vmt->fields.clear();
        for (int m = 0; m < num; ++m) {
            InfoFieldInfo field{};
            if (!readByte(&field.scope) || !readInt32(&field.offset) || !readInt32(&field.case_id) ||
                !readString(&field.name) || !readString(&field.type)) {
                return false;
            }
            int xnum = 0;
            if (!readInt32(&xnum) || xnum < 0) {
                return false;
            }
            for (int xm = 0; xm < xnum; ++xm) {
                XrefRec xref{};
                std::uint8_t type = 0;
                if (!readByte(&type) || !readDword(&xref.adr) || !readInt32(&xref.offset)) {
                    return false;
                }
                xref.type = static_cast<char>(type);
                field.xrefs.push_back(xref);
            }
            vmt->fields.push_back(std::move(field));
        }

        if (!readInt32(&num) || num < 0) {
            return false;
        }
        vmt->methods.clear();
        for (int m = 0; m < num; ++m) {
            MethodRec method{};
            std::uint8_t abstract = 0;
            std::uint8_t mkind = 0;
            if (!readByte(&abstract) || !readByte(&mkind) || !readInt32(&method.id) || !readDword(&method.address) ||
                !readString(&method.name)) {
                return false;
            }
            method.abstract = abstract != 0;
            method.kind = static_cast<char>(mkind);
            vmt->methods.push_back(std::move(method));
        }
        return true;
    }

    if (kind >= ikRefine && kind <= ikFunc) {
        if (!rec->proc_info) {
            rec->proc_info = std::make_unique<InfoProcInfo>();
        }
        InfoProcInfo* proc = rec->proc_info.get();
        if (!readDword(&proc->flags) || !readRaw(&proc->bp_base, sizeof(proc->bp_base)) ||
            !readRaw(&proc->ret_bytes, sizeof(proc->ret_bytes)) || !readInt32(&proc->proc_size) ||
            !readInt32(&proc->stack_size)) {
            return false;
        }

        if (!readInt32(&num) || num < 0) {
            return false;
        }
        proc->args.clear();
        for (int m = 0; m < num; ++m) {
            ArgInfo arg{};
            std::uint8_t reg = 0;
            if (!readByte(&arg.tag) || !readByte(&reg) || !readInt32(&arg.ndx) || !readInt32(&arg.size) ||
                !readString(&arg.name) || !readString(&arg.type_def)) {
                return false;
            }
            arg.reg = reg != 0;
            proc->args.push_back(std::move(arg));
        }

        if (!readInt32(&num) || num < 0) {
            return false;
        }
        proc->locals.clear();
        for (int m = 0; m < num; ++m) {
            LocalInfo local{};
            if (!readInt32(&local.ofs) || !readInt32(&local.size) || !readString(&local.name) ||
                !readString(&local.type_def)) {
                return false;
            }
            proc->locals.push_back(std::move(local));
        }
    }

    return true;
}

bool IdpReader::skipTreeNode() {
    int items_count = 0;
    if (!readInt32(&items_count) || items_count < 0) {
        return false;
    }
    int len = 0;
    if (!readInt32(&len) || len < 0) {
        return false;
    }
    if (len > max_buf_len_) {
        max_buf_len_ = len;
    }
    if (len > 0) {
        buf_.resize(static_cast<std::size_t>(len));
        if (!readRaw(buf_.data(), static_cast<std::size_t>(len))) {
            return false;
        }
    }
    for (int i = 0; i < items_count; ++i) {
        if (!skipTreeNode()) {
            return false;
        }
    }
    return true;
}

int countIdpTreeNodes(const IdpTreeNode& node) {
    int total = 1;
    for (const IdpTreeNode& child : node.children) {
        total += countIdpTreeNodes(child);
    }
    return total;
}

bool writeIdpTreeNode(FILE* out, const IdpTreeNode& node, IdpWriteCtx* ctx) {
    const int child_count = static_cast<int>(node.children.size());
    if (!writeInt32(out, child_count)) {
        return false;
    }
    if (!writeString(out, node.text, ctx)) {
        return false;
    }
    for (const IdpTreeNode& child : node.children) {
        if (!writeIdpTreeNode(out, child, ctx)) {
            return false;
        }
    }
    return true;
}

bool writeRaw(FILE* out, const void* data, std::size_t size) {
    return std::fwrite(data, 1, size, out) == size;
}

bool writeInt32(FILE* out, int value) {
    return writeRaw(out, &value, sizeof(value));
}

bool writeDword(FILE* out, std::uint32_t value) {
    return writeRaw(out, &value, sizeof(value));
}

bool writeByte(FILE* out, std::uint8_t value) {
    return writeRaw(out, &value, sizeof(value));
}

bool writeString(FILE* out, const IdrString& value, IdpWriteCtx* ctx) {
    const int len = static_cast<int>(value.size());
    trackLen(ctx, len);
    if (!writeInt32(out, len)) {
        return false;
    }
    if (len == 0) {
        return true;
    }
    return writeRaw(out, value.data(), static_cast<std::size_t>(len));
}

bool writeInfoRec(FILE* out, InfoRec& rec, IdpWriteCtx* ctx) {
    rec.ensurePayloadForKind();

    const int kb_idx = rec.kb_idx;
    if (!writeInt32(out, kb_idx)) {
        return false;
    }
    if (!writeString(out, rec.getName(), ctx)) {
        return false;
    }
    if (!writeString(out, rec.type, ctx)) {
        return false;
    }

    // Legacy writes a 32-bit pointer width (BCB6 / Win32 IDP).
    const std::uint32_t picode_present = rec.picode ? 1u : 0u;
    if (!writeDword(out, picode_present)) {
        return false;
    }
    if (rec.picode) {
        if (!writeByte(out, rec.picode->op)) {
            return false;
        }
        if (rec.picode->op == OP_CALL) {
            if (!writeDword(out, rec.picode->ofs.address)) {
                return false;
            }
        } else {
            if (!writeInt32(out, rec.picode->ofs.offset)) {
                return false;
            }
        }
        if (!writeString(out, rec.picode->name, ctx)) {
            return false;
        }
    }

    const int xref_num = static_cast<int>(rec.xrefs.size());
    if (!writeInt32(out, xref_num)) {
        return false;
    }
    for (const XrefRec& xref : rec.xrefs) {
        if (!writeByte(out, static_cast<std::uint8_t>(xref.type))) {
            return false;
        }
        if (!writeDword(out, xref.adr)) {
            return false;
        }
        if (!writeInt32(out, xref.offset)) {
            return false;
        }
    }

    if (rec.kind == ikResString) {
        const InfoResStringInfo* rs = rec.rsInfo();
        if (!rs || !writeString(out, rs->value, ctx)) {
            return false;
        }
    } else if (rec.kind == ikVMT) {
        const InfoVmtInfo* vmt = rec.vmtInfo();
        if (!vmt) {
            return false;
        }

        int num = static_cast<int>(vmt->interfaces.size());
        if (!writeInt32(out, num)) {
            return false;
        }
        for (const IdrString& iface : vmt->interfaces) {
            if (!writeString(out, iface, ctx)) {
                return false;
            }
        }

        num = static_cast<int>(vmt->fields.size());
        if (!writeInt32(out, num)) {
            return false;
        }
        for (const InfoFieldInfo& field : vmt->fields) {
            if (!writeByte(out, field.scope)) {
                return false;
            }
            if (!writeInt32(out, field.offset)) {
                return false;
            }
            if (!writeInt32(out, field.case_id)) {
                return false;
            }
            if (!writeString(out, field.name, ctx)) {
                return false;
            }
            if (!writeString(out, field.type, ctx)) {
                return false;
            }

            const int xnum = static_cast<int>(field.xrefs.size());
            if (!writeInt32(out, xnum)) {
                return false;
            }
            for (const XrefRec& xref : field.xrefs) {
                if (!writeByte(out, static_cast<std::uint8_t>(xref.type))) {
                    return false;
                }
                if (!writeDword(out, xref.adr)) {
                    return false;
                }
                if (!writeInt32(out, xref.offset)) {
                    return false;
                }
            }
        }

        num = static_cast<int>(vmt->methods.size());
        if (!writeInt32(out, num)) {
            return false;
        }
        for (const MethodRec& method : vmt->methods) {
            const std::uint8_t abstract = method.abstract ? 1u : 0u;
            if (!writeByte(out, abstract)) {
                return false;
            }
            if (!writeByte(out, static_cast<std::uint8_t>(method.kind))) {
                return false;
            }
            if (!writeInt32(out, method.id)) {
                return false;
            }
            if (!writeDword(out, method.address)) {
                return false;
            }
            if (!writeString(out, method.name, ctx)) {
                return false;
            }
        }
    } else if (rec.kind >= ikRefine && rec.kind <= ikFunc) {
        const InfoProcInfo* proc = rec.procInfo();
        if (!proc) {
            return false;
        }

        if (!writeDword(out, proc->flags)) {
            return false;
        }
        if (!writeRaw(out, &proc->bp_base, sizeof(proc->bp_base))) {
            return false;
        }
        if (!writeRaw(out, &proc->ret_bytes, sizeof(proc->ret_bytes))) {
            return false;
        }
        if (!writeInt32(out, proc->proc_size)) {
            return false;
        }
        if (!writeInt32(out, proc->stack_size)) {
            return false;
        }

        int num = static_cast<int>(proc->args.size());
        if (!writeInt32(out, num)) {
            return false;
        }
        for (const ArgInfo& arg : proc->args) {
            if (!writeByte(out, arg.tag)) {
                return false;
            }
            const std::uint8_t reg = arg.reg ? 1u : 0u;
            if (!writeByte(out, reg)) {
                return false;
            }
            if (!writeInt32(out, arg.ndx)) {
                return false;
            }
            if (!writeInt32(out, arg.size)) {
                return false;
            }
            if (!writeString(out, arg.name, ctx)) {
                return false;
            }
            if (!writeString(out, arg.type_def, ctx)) {
                return false;
            }
        }

        num = static_cast<int>(proc->locals.size());
        if (!writeInt32(out, num)) {
            return false;
        }
        for (const LocalInfo& local : proc->locals) {
            if (!writeInt32(out, local.ofs)) {
                return false;
            }
            if (!writeInt32(out, local.size)) {
                return false;
            }
            if (!writeString(out, local.name, ctx)) {
                return false;
            }
            if (!writeString(out, local.type_def, ctx)) {
                return false;
            }
        }
    }

    return true;
}

}  // namespace idp_detail
}  // namespace export_fmt
}  // namespace idr
