#include "idr/export.h"

#include "analyze/analyze_util.h"
#include "export/idc_bridge.h"

#include <core/address.h>
#include "kb/kb_util.h"

#include <cctype>
#include <cstdio>
#include <filesystem>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace idr {
namespace export_fmt {

namespace {

using analyze::AnalyzeContext;

namespace fs = std::filesystem;

bool ensureDir(const std::string& path) {
    if (path.empty()) {
        return false;
    }
    std::error_code ec;
    fs::create_directories(path, ec);
    return fs::is_directory(path);
}

std::string joinPath(const std::string& dir, const std::string& name) {
    std::string out = dir;
    if (!out.empty() && out.back() != '/' && out.back() != '\\') {
        out += '/';
    }
    out += name;
    return out;
}

bool hasUnknownType(const std::string& s) {
    return s.find(":?") != std::string::npos;
}

std::string unitDisplayName(const UnitRec& unit) {
    if (!unit.names.empty()) {
        return unit.names[0];
    }
    return ".Unit" + std::to_string(unit.iniOrder);
}

void writeDecompilerHeader(FILE* f) {
    std::fprintf(f, "//---------------------------------------------------------------------------\n");
    std::fprintf(f, "// IDR decompiler output (modern idr-cli)\n");
    std::fprintf(f, "//---------------------------------------------------------------------------\n");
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

std::string dfmFileName(const std::string& res_name) {
    if (idr_same_text(res_name, "prn")) {
        return "Fprn";
    }
    return res_name;
}

void writeAsmBlock(AnalyzeContext& ctx, FILE* f, DWord from_adr) {
    const int from_pos = ctx.adr2Pos(from_adr);
    if (from_pos < 0) {
        return;
    }

    const int proc_size = ctx.getProcSize(from_adr);
    int cur_pos = from_pos;
    DWord cur_adr = from_adr;

    disasm::DisInfo dis{};
    char line[128];

    for (int guard = 0; guard < MAX_DISASSEMBLE; ++guard) {
        if (proc_size && cur_adr - from_adr >= static_cast<DWord>(proc_size)) {
            break;
        }

        const int instr_len =
            ctx.disasm().Disassemble(ctx.code() + cur_pos, static_cast<std::int64_t>(cur_adr), &dis, line);
        if (instr_len <= 0) {
            ++cur_pos;
            ++cur_adr;
            continue;
        }

        std::fprintf(f, "  %08X    %s\n", cur_adr, line);
        if (dis.Ret) {
            break;
        }
        cur_pos += instr_len;
        cur_adr += instr_len;
    }
}

void writeProcImplementation(AnalyzeContext& ctx, FILE* f, DWord adr, InfoRec* rec_n) {
    if (!rec_n || !rec_n->procInfo()) {
        return;
    }

    std::fprintf(f, "//%08X\n", adr);
    const std::string proto = rec_n->makePrototype(adr, true, false, false, true, false);
    if (!hasUnknownType(proto)) {
        std::fprintf(f, "%s\n", proto.c_str());
        std::fprintf(f, "begin\n");
        std::fprintf(f, "{*\n");
        writeAsmBlock(ctx, f, adr);
        std::fprintf(f, "*}\n");
        std::fprintf(f, "end;\n\n");
    } else {
        std::fprintf(f, "{*%s\n", proto.c_str());
        std::fprintf(f, "begin\n");
        writeAsmBlock(ctx, f, adr);
        std::fprintf(f, "end;*}\n\n");
    }
}

bool exportDfmFiles(AnalyzeContext& ctx, const std::string& out_dir,
                    std::map<std::string, std::string>* class_to_dfm) {
    const auto forms = ctx.pe().enumDfmResources();
    for (const PeDfmResource& form : forms) {
        const std::vector<Byte> blob = ctx.pe().readDfmBlob(form);
        if (blob.empty()) {
            continue;
        }

        const std::string dfm_name = dfmFileName(form.name);
        const std::string path = joinPath(out_dir, dfm_name + ".dfm");
        FILE* f = std::fopen(path.c_str(), "wb");
        if (!f) {
            return false;
        }
        std::fwrite(blob.data(), 1, blob.size(), f);
        std::fclose(f);

        const std::string class_name = parseDfmClassName(blob);
        if (!class_name.empty()) {
            class_to_dfm->emplace(class_name, dfm_name);
        }
    }
    return true;
}

const PeDfmResource* findFormForClass(const AnalyzeContext& ctx, const std::string& class_name,
                                      const std::map<std::string, std::string>& class_to_dfm) {
    const auto it = class_to_dfm.find(class_name);
    if (it == class_to_dfm.end()) {
        return nullptr;
    }
    const auto forms = ctx.pe().enumDfmResources();
    for (const PeDfmResource& form : forms) {
        if (idr_same_text(dfmFileName(form.name), it->second)) {
            return &form;
        }
    }
    return nullptr;
}

bool writeUnitPas(AnalyzeContext& ctx, const UnitRec& unit, const std::string& out_dir,
                  const std::map<std::string, std::string>& class_to_dfm) {
    if (unit.trivial || unit.kb) {
        return true;
    }

    const std::string unit_name = unitDisplayName(unit);
    const std::string path = joinPath(out_dir, unit_name + ".pas");
    FILE* f = std::fopen(path.c_str(), "wt");
    if (!f) {
        return false;
    }

    writeDecompilerHeader(f);
    std::fprintf(f, "unit %s;\n\n", unit_name.c_str());
    std::fprintf(f, "interface\n");

    std::set<std::string> uses_lines{"SysUtils", "Classes"};
    std::vector<std::string> body_lines;
    bool type_present = false;
    bool is_form = false;
    const PeDfmResource* form = nullptr;

    for (DWord adr = static_cast<DWord>(unit.fromAdr); adr < static_cast<DWord>(unit.toAdr); ++adr) {
        InfoRec* rec_n = ctx.getInfoRecByAdr(adr);
        if (!rec_n) {
            continue;
        }

        const std::uint8_t kind = rec_n->kind;
        if (kind == ikEnumeration || kind == ikSet || kind == ikMethod || kind == ikArray || kind == ikRecord ||
            kind == ikDynArray) {
            type_present = true;
            std::string line = "  " + rec_n->getName() + " = ?;";
            body_lines.push_back(line);
            continue;
        }

        if (kind != ikVMT) {
            continue;
        }

        type_present = true;
        const std::string class_name = rec_n->getName();
        form = findFormForClass(ctx, class_name, class_to_dfm);
        if (form) {
            is_form = true;
        }

        const DWord parent_adr = analyze::queryParentAdr(ctx, adr);
        const std::string parent_name = analyze::queryClsName(ctx, parent_adr);
        body_lines.push_back("  " + class_name + " = class(" + (parent_name.empty() ? "TObject" : parent_name) + ")");

        std::vector<std::string> published_lines;
        std::vector<std::string> public_lines;

        if (rec_n->vmtInfo()) {
            for (const InfoFieldInfo& field : rec_n->vmtInfo()->fields) {
                std::string field_name = field.name.empty() ? "f" + address::val2Str0(field.offset) : field.name;
                std::string type_name = field.type.empty() ? "?" : trim_type_name(field.type);
                const bool comment = field.type.empty();
                std::string line;
                if (!comment) {
                    line = "    " + field_name + ":" + type_name + ";//f" + address::val2Str0(field.offset);
                } else {
                    line = "    //" + field_name + ":" + type_name + ";//f" + address::val2Str0(field.offset);
                }
                public_lines.push_back(line);
            }

            for (const MethodRec& method : rec_n->vmtInfo()->methods) {
                InfoRec* method_rec = ctx.getInfoRecByAdr(method.address);
                if (!method_rec) {
                    continue;
                }

                if (method.kind == 'V') {
                    std::string proc_name = method_rec->makePrototype(method.address, true, false, false, false, false);
                    if (!proc_name.empty() && proc_name.back() == ';') {
                        proc_name.pop_back();
                    }
                    proc_name += " virtual;";
                    std::string line;
                    if (!hasUnknownType(proc_name)) {
                        line = "    " + proc_name + "//" + address::val2Str8(method.address);
                    } else {
                        line = "    //" + proc_name + "//" + address::val2Str8(method.address);
                    }
                    public_lines.push_back(line);
                    continue;
                }

                if (method.kind == 'D') {
                    std::string proc_name = method_rec->makePrototype(method.address, true, false, false, false, false);
                    if (!proc_name.empty() && proc_name.back() == ';') {
                        proc_name.pop_back();
                    }
                    proc_name += " dynamic;";
                    std::string line;
                    if (!hasUnknownType(proc_name)) {
                        line = "    " + proc_name + "//" + address::val2Str8(method.address);
                    } else {
                        line = "    //" + proc_name + "//" + address::val2Str8(method.address);
                    }
                    public_lines.push_back(line);
                    continue;
                }

                if (method.kind == 'M') {
                    std::string proc_name = method_rec->makePrototype(method.address, true, false, false, false, false);
                    std::string line;
                    if (!hasUnknownType(proc_name)) {
                        line = "    " + proc_name + "//" + address::val2Str8(method.address);
                    } else {
                        line = "    //" + proc_name + "//" + address::val2Str8(method.address);
                    }
                    published_lines.push_back(line);
                }
            }
        }

        for (DWord adr1 = static_cast<DWord>(unit.fromAdr); adr1 < static_cast<DWord>(unit.toAdr); ++adr1) {
            if (adr1 == static_cast<DWord>(unit.iniadr) || adr1 == static_cast<DWord>(unit.finadr)) {
                continue;
            }
            InfoRec* proc_rec = ctx.getInfoRecByAdr(adr1);
            if (!proc_rec || !proc_rec->procInfo()) {
                continue;
            }
            const std::string full_name = proc_rec->getName();
            const auto dot = full_name.find('.');
            if (dot == std::string::npos || !idr_same_text(full_name.substr(0, dot), class_name)) {
                continue;
            }
            if (proc_rec->procInfo()->flags & (PF_VIRTUAL | PF_DYNAMIC | PF_EVENT)) {
                continue;
            }
            if (proc_rec->kind == ikConstructor || (proc_rec->procInfo()->flags & PF_METHOD)) {
                std::string proc_name = proc_rec->makePrototype(adr1, true, false, false, false, false);
                std::string line;
                if (!hasUnknownType(proc_name)) {
                    line = "    " + proc_name + "//" + address::val2Str8(adr1);
                } else {
                    line = "    //" + proc_name + "//" + address::val2Str8(adr1);
                }
                bool found = false;
                for (const std::string& existing : body_lines) {
                    if (existing == line) {
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    body_lines.push_back(line);
                }
            }
        }

        if (!published_lines.empty()) {
            body_lines.push_back("  published");
            for (const std::string& line : published_lines) {
                body_lines.push_back(line);
            }
        }
        if (!public_lines.empty()) {
            body_lines.push_back("  public");
            for (const std::string& line : public_lines) {
                body_lines.push_back(line);
            }
        }
        body_lines.push_back("  end;");
    }

    if (!uses_lines.empty()) {
        std::fprintf(f, "\nuses\n  ");
        bool first = true;
        for (const std::string& use : uses_lines) {
            if (!first) {
                std::fputc(',', f);
            }
            std::fprintf(f, "%s", use.c_str());
            first = false;
        }
        std::fprintf(f, ";\n\n");
    }

    if (type_present) {
        std::fprintf(f, "type\n");
    }
    for (const std::string& line : body_lines) {
        std::fprintf(f, "%s\n", line.c_str());
    }

    for (DWord adr = static_cast<DWord>(unit.fromAdr); adr < static_cast<DWord>(unit.toAdr); ++adr) {
        if (adr == static_cast<DWord>(unit.iniadr) || adr == static_cast<DWord>(unit.finadr)) {
            continue;
        }
        InfoRec* rec_n = ctx.getInfoRecByAdr(adr);
        if (!rec_n || !rec_n->procInfo()) {
            continue;
        }
        std::string proc_name = rec_n->makePrototype(adr, true, false, false, false, false);
        std::string line;
        if (!hasUnknownType(proc_name)) {
            line = "    " + proc_name + "//" + address::val2Str8(adr);
        } else {
            line = "    //" + proc_name + "//" + address::val2Str8(adr);
        }
        bool in_body = false;
        for (const std::string& existing : body_lines) {
            if (existing == line) {
                in_body = true;
                break;
            }
        }
        if (!in_body) {
            std::fprintf(f, "%s\n", line.c_str());
        }
    }

    std::fprintf(f, "\nimplementation\n\n");
    if (is_form) {
        std::fprintf(f, "{$R *.DFM}\n\n");
    }

    for (DWord adr = static_cast<DWord>(unit.fromAdr); adr < static_cast<DWord>(unit.toAdr); ++adr) {
        if (adr == static_cast<DWord>(unit.iniadr) || adr == static_cast<DWord>(unit.finadr)) {
            continue;
        }
        InfoRec* rec_n = ctx.getInfoRecByAdr(adr);
        if (!rec_n || !rec_n->procInfo()) {
            continue;
        }
        if (rec_n->kind == ikConstructor || rec_n->kind == ikDestructor || rec_n->kind == ikProc ||
            rec_n->kind == ikFunc) {
            writeProcImplementation(ctx, f, adr, rec_n);
        }
    }

    if (!unit.trivialIni || !unit.trivialFin) {
        std::fprintf(f, "Initialization\n");
        if (!unit.trivialIni) {
            std::fprintf(f, "//%08X\n", static_cast<DWord>(unit.iniadr));
            std::fprintf(f, "{*\n");
            writeAsmBlock(ctx, f, static_cast<DWord>(unit.iniadr));
            std::fprintf(f, "*}\n");
        }
        std::fprintf(f, "Finalization\n");
        if (!unit.trivialFin) {
            std::fprintf(f, "//%08X\n", static_cast<DWord>(unit.finadr));
            std::fprintf(f, "{*\n");
            writeAsmBlock(ctx, f, static_cast<DWord>(unit.finadr));
            std::fprintf(f, "*}\n");
        }
    }

    std::fprintf(f, "end.");
    std::fclose(f);
    return true;
}

bool writeDpr(AnalyzeContext& ctx, const std::string& out_dir, const UnitRec& main_unit) {
    const std::string unit_name = unitDisplayName(main_unit);
    const std::string path = joinPath(out_dir, unit_name + ".dpr");
    FILE* f = std::fopen(path.c_str(), "wt");
    if (!f) {
        return false;
    }

    writeDecompilerHeader(f);

    const std::string ext = fs::path(ctx.pe().sourcePath()).extension().string();
    const bool is_library = idr_same_text(ext, ".dll") || idr_same_text(ext, ".bpl");
    if (is_library) {
        std::fprintf(f, "library %s;\n\n", unit_name.c_str());
    } else {
        std::fprintf(f, "program %s;\n\n", unit_name.c_str());
    }

    std::fprintf(f, "uses\n");
    std::fprintf(f, "  SysUtils, Classes;\n\n");
    std::fprintf(f, "{$R *.res}\n\n");

    std::fprintf(f, "//%08X\n", ctx.entryPoint());
    std::fprintf(f, "begin\n");
    std::fprintf(f, "{*\n");
    writeAsmBlock(ctx, f, ctx.entryPoint());
    std::fprintf(f, "*}\n");
    std::fprintf(f, "end.\n");
    std::fclose(f);
    return true;
}

}  // namespace

bool writePas(AnalyzeContext& ctx, const std::string& out_dir) {
    if (out_dir.empty()) {
        return false;
    }
    if (!ensureDir(out_dir)) {
        return false;
    }

    std::map<std::string, std::string> class_to_dfm;
    if (!exportDfmFiles(ctx, out_dir, &class_to_dfm)) {
        return false;
    }

    const std::vector<UnitRec>& units = ctx.units();
    if (units.empty()) {
        return false;
    }

    for (const UnitRec& unit : units) {
        if (!writeUnitPas(ctx, unit, out_dir, class_to_dfm)) {
            return false;
        }
    }

    return writeDpr(ctx, out_dir, units.back());
}

}  // namespace export_fmt
}  // namespace idr
