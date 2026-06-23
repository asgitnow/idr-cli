#include "idr/export.h"

#include "export/export_util.h"

#include <core/address.h>

#include <cstdio>
#include <cstring>
#include <string>

namespace idr {
namespace export_fmt {

namespace {

using analyze::AnalyzeContext;

void outputLine(FILE* out_f, std::uint8_t flags, DWord adr, const std::string& content) {
    if (flags & 0x10) {
        const char* p = std::strchr(content.c_str(), ';');
        if (p) {
            std::fprintf(out_f, "C %08X %s\n", adr, p + 1);
        }
        return;
    }

    if (flags & 4) {
        std::fputc('<', out_f);
    } else if (flags & 8) {
        std::fputc('>', out_f);
    } else {
        std::fputc(' ', out_f);
    }
    std::fprintf(out_f, "%08X    %s\n", adr, content.c_str());
}

void outputCode(AnalyzeContext& ctx, FILE* out_f, DWord from_adr, const std::string& prototype, bool only_comments) {
    const int from_pos = ctx.adr2Pos(from_adr);
    if (from_pos < 0) {
        return;
    }

    int out_rows = MAX_DISASSEMBLE;
    if (ctx.isFlagSet(cfImport, from_pos)) {
        out_rows = 1;
    }

    if (!only_comments && !prototype.empty()) {
        std::fprintf(out_f, "//---------------------------------------------------------------------------\n");
        std::fprintf(out_f, "//%s\n", prototype.c_str());
    }

    const int proc_size = ctx.getProcSize(from_adr);
    int cur_pos = from_pos;
    DWord cur_adr = from_adr;
    DWord last_mov_adr = 0;
    DWord last_adr = 0;
    int row = 0;

    disasm::DisInfo dis_info{};
    char dis_line[100];

    while (row < out_rows) {
        if (cur_adr != from_adr && proc_size && cur_adr - from_adr >= static_cast<DWord>(proc_size)) {
            break;
        }

        std::uint8_t flags = 0;
        if (only_comments) {
            flags |= 0x10;
        }
        if (ctx.isFlagSet(cfLoc, cur_pos)) {
            flags |= 1;
        }
        if (ctx.isFlagSet(cfSkip | cfDSkip, cur_pos)) {
            flags |= 2;
        }

        if (ctx.isFlagSet(cfETable, cur_pos)) {
            int num = *reinterpret_cast<const int*>(ctx.code() + cur_pos);
            outputLine(out_f, flags, cur_adr, "dd          " + std::to_string(num));
            ++row;
            cur_pos += 4;
            cur_adr += 4;

            for (int k = 0; k < num; ++k) {
                DWord adr = *reinterpret_cast<const DWord*>(ctx.code() + cur_pos);
                std::string line = "dd          " + address::val2Str8(adr);
                if (ctx.isValidCodeAdr(adr)) {
                    if (InfoRec* info = ctx.getInfoRecByAdr(adr)) {
                        if (info->hasName()) {
                            line += ";" + info->getName();
                        }
                    }
                }
                outputLine(out_f, flags, cur_adr, line);
                ++row;

                cur_pos += 4;
                cur_adr += 4;
                adr = *reinterpret_cast<const DWord*>(ctx.code() + cur_pos);
                outputLine(out_f, flags, cur_adr, "dd          " + address::val2Str8(adr));
                ++row;

                cur_pos += 4;
                cur_adr += 4;
            }
            continue;
        }

        const Byte b1 = ctx.code()[cur_pos];
        const Byte b2 = ctx.code()[cur_pos + 1];

        const int instr_len =
            ctx.disasm().Disassemble(ctx.code() + cur_pos, static_cast<std::int64_t>(cur_adr), &dis_info, dis_line);
        if (!instr_len) {
            outputLine(out_f, flags, cur_adr, "???");
            ++row;
            ++cur_pos;
            ++cur_adr;
            continue;
        }

        const std::uint8_t op = ctx.disasm().GetOp(dis_info.Mnem);
        bool has_name_inside = false;
        DWord name_inside_adr = 0;
        for (int k = 1; k < instr_len; ++k) {
            if (ctx.infos().get(cur_pos + k)) {
                has_name_inside = true;
                name_inside_adr = cur_adr + static_cast<DWord>(k);
                break;
            }
        }

        std::string line = dis_line;

        if (cur_adr >= last_adr) {
            last_adr = 0;
        }

        if (dis_info.Ret && (!last_adr || cur_adr == last_adr)) {
            outputLine(out_f, flags, cur_adr, line);
            break;
        }

        if (op == disasm::OP_MOV) {
            last_mov_adr = dis_info.Offset;
        }

        if (b1 == 0xEB || (b1 >= 0x70 && b1 <= 0x7F) || (b1 == 0xF && b2 >= 0x80 && b2 <= 0x8F)) {
            DWord adr = dis_info.Immediate;
            if (ctx.isValidCodeAdr(adr)) {
                if (op == disasm::OP_JMP) {
                    const int ap = ctx.adr2Pos(adr);
                    if (InfoRec* info = ctx.getInfoRecByAdr(adr)) {
                        if (ctx.isFlagSet(cfProcStart, ap) && info->hasName()) {
                            line = "jmp         " + info->getName();
                        }
                    }
                }
                flags |= 8;
                if (adr >= from_adr && adr > last_adr) {
                    last_adr = adr;
                }
            }
            outputLine(out_f, flags, cur_adr, line);
            ++row;
            cur_pos += instr_len;
            cur_adr += instr_len;
            continue;
        }

        if (b1 == 0xE9) {
            DWord adr = dis_info.Immediate;
            InfoRec* jmp_target = nullptr;
            if (ctx.isValidCodeAdr(adr)) {
                const int ap = ctx.adr2Pos(adr);
                jmp_target = ctx.getInfoRecByAdr(adr);
                if (jmp_target && ctx.isFlagSet(cfProcStart, ap) && jmp_target->hasName()) {
                    line = "jmp         " + jmp_target->getName();
                }
                flags |= 8;
                if (!jmp_target && adr >= from_adr && adr > last_adr) {
                    last_adr = adr;
                }
            }
            outputLine(out_f, flags, cur_adr, line);
            ++row;
            cur_pos += instr_len;
            cur_adr += instr_len;
            continue;
        }

        if (dis_info.Call) {
            DWord adr = dis_info.Immediate;
            if (ctx.isValidCodeAdr(adr)) {
                if (InfoRec* info = ctx.getInfoRecByAdr(adr)) {
                    if (info->hasName()) {
                        line = "call        " + info->getName();
                        if (info->sameName("@Halt0") && from_adr == ctx.entryPoint() && !last_adr) {
                            outputLine(out_f, flags, cur_adr, line);
                            break;
                        }
                    }
                }
            }
            if (InfoRec* info = ctx.getInfoRecByAdr(cur_adr)) {
                if (info->picode) {
                    line += ";" + makePicodeComment(info->picode.get());
                }
            }
            outputLine(out_f, flags, cur_adr, line);
            ++row;
            cur_pos += instr_len;
            cur_adr += instr_len;
            continue;
        }

        if (b1 == 0xFF && (b2 & 0x38) == 0x20 && dis_info.OpType[0] == disasm::otMEM &&
            ctx.isValidImageAdr(dis_info.Offset)) {
            outputLine(out_f, flags, cur_adr, line);
            ++row;
            if (!ctx.isValidCodeAdr(dis_info.Offset)) {
                break;
            }

            DWord c_tbl_adr = 0;
            const DWord j_tbl_adr = *reinterpret_cast<const DWord*>(ctx.code() + cur_pos + instr_len - 4);
            int pos = cur_pos + instr_len;
            DWord adr = cur_adr + static_cast<DWord>(instr_len);
            if (adr <= last_mov_adr && last_mov_adr < j_tbl_adr) {
                c_tbl_adr = last_mov_adr;
            }

            if (c_tbl_adr) {
                const int c_num = static_cast<int>(j_tbl_adr - c_tbl_adr);
                for (int k = 0; k < c_num; ++k) {
                    const Byte db = ctx.code()[pos];
                    outputLine(out_f, flags, cur_adr, "db          " + std::to_string(db));
                    ++row;
                    ++pos;
                    ++adr;
                }
            }

            for (int k = 0; k < 4096; ++k) {
                if (ctx.isFlagSet(cfLoc, pos)) {
                    break;
                }

                const DWord adr1 = *reinterpret_cast<const DWord*>(ctx.code() + pos);
                if (!ctx.isValidCodeAdr(adr1) || adr1 < from_adr) {
                    break;
                }

                outputLine(out_f, flags, cur_adr, "dd          " + address::val2Str8(adr1));
                ++row;
                ctx.setFlag(cfLoc, ctx.adr2Pos(adr1));

                pos += 4;
                adr += 4;
                if (adr1 > last_adr) {
                    last_adr = adr1;
                }
            }
            if (adr > last_adr) {
                last_adr = adr;
            }
            cur_pos = pos;
            cur_adr = adr;
            continue;
        }

        if (b1 == 0x68) {
            const int n_pos = cur_pos + instr_len;
            if ((ctx.code()[n_pos] == 0x64 && ctx.code()[n_pos + 1] == 0xFF &&
                 ((ctx.code()[n_pos + 2] >= 0x30 && ctx.code()[n_pos + 2] <= 0x37) ||
                  ctx.code()[n_pos + 2] == 0x75)) ||
                ctx.code()[n_pos] == 0xC3) {
                DWord adr = dis_info.Immediate;
                if (ctx.isValidCodeAdr(adr)) {
                    if (adr > last_adr) {
                        last_adr = adr;
                    }
                    int pos = ctx.adr2Pos(adr);
                    if (pos >= 0 && ctx.code()[pos] == 0xE9) {
                        disasm::DisInfo dis_info1{};
                        const int instr_len1 =
                            ctx.disasm().Disassemble(ctx.code() + pos, static_cast<std::int64_t>(adr), &dis_info1, nullptr);
                        if (InfoRec* info = ctx.getInfoRecByAdr(dis_info1.Immediate)) {
                            if (info->sameName("@HandleFinally")) {
                                pos += instr_len1;
                                adr += static_cast<DWord>(instr_len1);
                                disasm::DisInfo dis_info2{};
                                const int instr_len2 =
                                    ctx.disasm().Disassemble(ctx.code() + pos, static_cast<std::int64_t>(adr), &dis_info2, nullptr);
                                adr += static_cast<DWord>(instr_len2);
                                if (adr > last_adr) {
                                    last_adr = adr;
                                }
                            } else if (info->sameName("@HandleAnyException") || info->sameName("@HandleAutoException")) {
                                pos += instr_len1;
                                adr += static_cast<DWord>(instr_len1);
                                disasm::DisInfo dis_info2{};
                                const int instr_len2 =
                                    ctx.disasm().Disassemble(ctx.code() + pos, static_cast<std::int64_t>(adr), &dis_info2, nullptr);
                                adr += static_cast<DWord>(instr_len2);
                                if (adr > last_adr) {
                                    last_adr = adr;
                                }
                            } else if (info->sameName("@HandleOnException")) {
                                pos += instr_len1;
                                adr += static_cast<DWord>(instr_len1);
                                ctx.setFlag(cfETable, pos);
                                const int num = *reinterpret_cast<const int*>(ctx.code() + pos);
                                pos += 4;
                                if (adr + 4 + static_cast<DWord>(8 * num) > last_adr) {
                                    last_adr = adr + 4 + static_cast<DWord>(8 * num);
                                }
                                for (int k = 0; k < num; ++k) {
                                    pos += 8;
                                }
                            }
                        }
                    }
                }
                outputLine(out_f, flags, cur_adr, line);
                ++row;
                cur_pos += instr_len;
                cur_adr += instr_len;
                continue;
            }
        }

        std::string name_inside_text;
        std::string comment;
        if (has_name_inside) {
            if (InfoRec* info = ctx.getInfoRecByAdr(name_inside_adr)) {
                if (info->hasName()) {
                    name_inside_text = info->getName();
                    if (!info->type.empty()) {
                        name_inside_text += ":" + info->type;
                    }
                }
            }
        }

        if (InfoRec* info = ctx.getInfoRecByAdr(cur_adr)) {
            if (info->picode) {
                comment = makePicodeComment(info->picode.get());
            }
        }

        DWord target_adr = 0;
        if (ctx.isValidImageAdr(dis_info.Immediate)) {
            if (!ctx.isValidImageAdr(dis_info.Offset)) {
                target_adr = dis_info.Immediate;
            }
        } else if (ctx.isValidImageAdr(dis_info.Offset)) {
            target_adr = dis_info.Offset;
        }

        std::string name;
        std::string pname;
        std::string type;
        std::string ptype;
        if (target_adr) {
            const int pos = ctx.adr2Pos(target_adr);
            if (pos >= 0) {
                if (InfoRec* info = ctx.getInfoRecByAdr(target_adr)) {
                    if (info->kind == ikResString) {
                        name = info->getName() + ":PResStringRec";
                    } else if (info->hasName()) {
                        name = info->getName();
                        type = info->type;
                    } else if (ctx.isFlagSet(cfProcStart, pos)) {
                        name = defaultProcName(target_adr);
                    }
                } else if (ctx.delphiVersion() == 2) {
                    if (InfoRec* info = ctx.getInfoRecByAdr(target_adr + ctx.vmt().self_ptr)) {
                        if (info->kind == ikVMT && info->hasName()) {
                            name = info->getName();
                        }
                    }
                }

                const DWord ptr_adr = *reinterpret_cast<const DWord*>(ctx.code() + pos);
                if (ctx.isValidImageAdr(ptr_adr)) {
                    if (InfoRec* info = ctx.getInfoRecByAdr(ptr_adr)) {
                        if (info->hasName()) {
                            pname = info->getName();
                            ptype = info->type;
                        } else if (ctx.isFlagSet(cfProcStart, pos)) {
                            pname = defaultProcName(ptr_adr);
                        }
                    }
                }
            }
        }

        if (comment == name) {
            name.clear();
        }
        if (!pname.empty()) {
            if (!comment.empty()) {
                comment += " ";
            }
            comment += "^" + pname;
            if (!ptype.empty()) {
                comment += ":" + ptype;
            }
        } else if (!name.empty()) {
            if (!comment.empty()) {
                comment += " ";
            }
            comment += name;
            if (!type.empty()) {
                comment += ":" + type;
            }
        }

        if (!comment.empty() || !name_inside_text.empty()) {
            line += ";";
            if (!comment.empty()) {
                line += comment;
            }
            if (!name_inside_text.empty()) {
                line += "{" + name_inside_text + "}";
            }
        }

        if (static_cast<int>(line.size()) > MAXLEN) {
            line = line.substr(0, MAXLEN) + "...";
        }
        outputLine(out_f, flags, cur_adr, line);
        ++row;
        cur_pos += instr_len;
        cur_adr += instr_len;
    }
}

void writeUnit(AnalyzeContext& ctx, FILE* out_f, const UnitRec& unit) {
    std::fprintf(out_f, "//===========================================================================\n");
    std::fprintf(out_f, "//Unit%03d", unit.iniOrder);
    if (!unit.names.empty()) {
        std::fprintf(out_f, " (%s)", unit.names[0].c_str());
    }
    std::fprintf(out_f, "\n");

    for (DWord adr = static_cast<DWord>(unit.fromAdr); adr < static_cast<DWord>(unit.toAdr); ++adr) {
        if (adr == static_cast<DWord>(unit.finadr)) {
            if (!unit.trivialFin) {
                outputCode(ctx, out_f, adr, "procedure Finalization;", false);
            }
            continue;
        }
        if (adr == static_cast<DWord>(unit.iniadr)) {
            if (!unit.trivialIni) {
                outputCode(ctx, out_f, adr, "procedure Initialization;", false);
            }
            continue;
        }

        const int pos = ctx.adr2Pos(adr);
        InfoRec* rec_n = ctx.getInfoRec(pos);
        if (!rec_n) {
            continue;
        }

        bool imp = false;
        bool emb = false;
        const std::uint8_t kind = rec_n->kind;
        if (ctx.isFlagSet(cfProcStart, pos)) {
            imp = ctx.isFlagSet(cfImport, pos);
            if (rec_n->procInfo()) {
                emb = (rec_n->procInfo()->flags & PF_EMBED) != 0;
            }
        }

        if (kind == ikUnknown) {
            continue;
        }

        if (kind > ikUnknown && kind <= ikProcedure && rec_n->hasName()) {
            if (kind == ikEnumeration || kind == ikSet) {
                std::fprintf(out_f, "%08X <%s> %s\n", adr, typeKindName(kind), rec_n->getName().c_str());
            } else {
                std::fprintf(out_f, "%08X <%s> %s\n", adr, typeKindName(kind), rec_n->getName().c_str());
            }
            continue;
        }

        if (kind == ikResString) {
            if (rec_n->rsInfo()) {
                std::fprintf(out_f, "%08X <ResString> %s=%s\n", adr, rec_n->getName().c_str(),
                             rec_n->rsInfo()->value.c_str());
            }
            continue;
        }

        if (kind == ikVMT) {
            std::fprintf(out_f, "%08X <VMT> %s\n", adr, rec_n->getName().c_str());
            continue;
        }

        if (kind == ikGUID) {
            std::fprintf(out_f, "%08X <TGUID> %s\n", adr, guidToString(ctx.code() + pos).c_str());
            continue;
        }

        if (kind == ikConstructor || kind == ikDestructor) {
            outputCode(ctx, out_f, adr, rec_n->makePrototype(adr, true, false, false, true, false), false);
            continue;
        }

        if (kind == ikProc || kind == ikFunc) {
            std::string line;
            if (imp) {
                line += "import ";
            } else if (emb) {
                line += "embedded ";
            }
            line += rec_n->makePrototype(adr, true, false, false, true, false);
            outputCode(ctx, out_f, adr, line, false);
            continue;
        }

        if (ctx.isFlagSet(cfProcStart, pos)) {
            std::string line;
            if (emb) {
                line += "embedded ";
            }
            line += rec_n->makePrototype(adr, true, false, false, true, false);
            outputCode(ctx, out_f, adr, line, false);
        }
    }
}

}  // namespace

std::string baseNameNoExt(const std::string& path) {
    const auto slash = path.find_last_of("/\\");
    const auto dot = path.find_last_of('.');
    const std::size_t start = slash == std::string::npos ? 0 : slash + 1;
    const std::size_t end = dot == std::string::npos || dot <= start ? path.size() : dot;
    return path.substr(start, end - start);
}

std::string outputPath(const std::string& input_path, const std::string& out_dir, const std::string& ext) {
    const std::string file_name = baseNameNoExt(input_path) + ext;
    if (out_dir.empty()) {
        const auto slash = input_path.find_last_of("/\\");
        if (slash == std::string::npos) {
            return file_name;
        }
        return input_path.substr(0, slash + 1) + file_name;
    }

    std::string dir = out_dir;
    if (!dir.empty() && dir.back() != '/' && dir.back() != '\\') {
        dir += '/';
    }
    return dir + file_name;
}

bool writeLst(AnalyzeContext& ctx, const std::string& path) {
    FILE* out_f = std::fopen(path.c_str(), "wt");
    if (!out_f) {
        return false;
    }

    for (const UnitRec& unit : ctx.units()) {
        if (unit.kb || unit.trivial) {
            continue;
        }
        writeUnit(ctx, out_f, unit);
    }

    std::fclose(out_f);
    return true;
}

}  // namespace export_fmt
}  // namespace idr
