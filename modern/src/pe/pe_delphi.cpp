#include "idr/pe.h"

#include "idr/kb.h"

#include <core/address.h>

#include <algorithm>
#include <cctype>
#include <cstring>

namespace idr {
namespace {

constexpr int kDelphiVersions[] = {2, 3, 4, 5, 6, 7, 2005, 2006, 2007, 2009, 2010, 2011, 2012, 2013, 2014, 0};

struct BplVersionRec {
    const char* vcl;
    const char* rtl;
    int version;
};

constexpr BplVersionRec kDelphiBplVersions[] = {
    {"vcl30.dpl", "", 3},
    {"vcl40.bpl", "", 4},
    {"vcl60.bpl", "rtl60.bpl", 6},
    {"vcl70.bpl", "rtl70.bpl", 7},
    {"vcl90.bpl", "rtl90.bpl", 2005},
    {"vcl100.bpl", "rtl100.bpl", 2006},
    {"vcl120.bpl", "rtl120.bpl", 2009},
    {"", "", 0},
};

IdrString toLower(IdrString s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

bool isValidCodeAdr(const std::vector<SegmentInfo>& segments, std::uint32_t adr) {
    return address::adr2Pos(segments, adr) >= 0;
}

int scanDelphiVersionByRtti(const Byte* image,
                            std::uint32_t total_size,
                            const std::vector<SegmentInfo>& segments,
                            std::uint32_t code_base,
                            std::uint32_t code_size) {
    (void)code_base;
    (void)code_size;

    auto adr2pos = [&](std::uint32_t adr) { return address::adr2Pos(segments, adr); };

    std::uint32_t tcontrol_inst_size = 0;
    for (std::uint32_t n = 0; n + 14 <= total_size; n += 4) {
        if (image[n] == 7 && image[n + 1] == 8 && image[n + 2] == 'T' && image[n + 3] == 'C' &&
            image[n + 4] == 'o' && image[n + 5] == 'n' && image[n + 6] == 't' &&
            image[n + 7] == 'r' && image[n + 8] == 'o' && image[n + 9] == 'l') {
            const std::uint32_t vmt_adr =
                *reinterpret_cast<const std::uint32_t*>(image + n + 10);
            if (address::adr2Pos(segments, vmt_adr) < 0) {
                continue;
            }

            const int vmt_pos = adr2pos(vmt_adr);
            tcontrol_inst_size =
                *reinterpret_cast<const std::uint32_t*>(image + vmt_pos - 0x18);
            if (tcontrol_inst_size == 0xA8) {
                return 2;
            }

            tcontrol_inst_size =
                *reinterpret_cast<const std::uint32_t*>(image + vmt_pos - 0x1C);
            if (tcontrol_inst_size == 0xB0 || tcontrol_inst_size == 0xB4) {
                return 3;
            }

            tcontrol_inst_size =
                *reinterpret_cast<const std::uint32_t*>(image + vmt_pos - 0x28);
            if (tcontrol_inst_size == 0x114) {
                return 4;
            }
            if (tcontrol_inst_size == 0x120) {
                return 5;
            }
            if (tcontrol_inst_size == 0x15C) {
                for (std::uint32_t m = 0; m + 11 <= total_size; m += 4) {
                    if (image[m] == 7 && image[m + 1] == 5 && image[m + 2] == 'T' &&
                        image[m + 3] == 'F' && image[m + 4] == 'o' && image[m + 5] == 'r' &&
                        image[m + 6] == 'm') {
                        const std::uint32_t form_vmt =
                            *reinterpret_cast<const std::uint32_t*>(image + m + 7);
                        if (address::adr2Pos(segments, form_vmt) < 0) {
                            continue;
                        }
                        const int form_vmt_pos = adr2pos(form_vmt);
                        const std::uint32_t tform_inst_size =
                            *reinterpret_cast<const std::uint32_t*>(image + form_vmt_pos - 0x28);
                        if (tform_inst_size == 0x2F0) {
                            return 6;
                        }
                        if (tform_inst_size == 0x2F8) {
                            return 7;
                        }
                    }
                }
                break;
            }
            if (tcontrol_inst_size == 0x164) {
                return 2005;
            }
            if (tcontrol_inst_size == 0x190) {
                break;
            }

            tcontrol_inst_size =
                *reinterpret_cast<const std::uint32_t*>(image + vmt_pos - 0x34);
            if (tcontrol_inst_size == 0x1A4) {
                return 2009;
            }
        }
    }

    (void)tcontrol_inst_size;
    return -1;
}

int scanDelphiVersionByImports(const std::vector<IdrString>& import_modules) {
    IdrString rtl_bpl;
    IdrString vcl_bpl;
    for (const IdrString& mod : import_modules) {
        const IdrString lower = toLower(mod);
        if (lower.rfind("rtl", 0) == 0) {
            rtl_bpl = lower;
        } else if (lower.rfind("vcl", 0) == 0) {
            vcl_bpl = lower;
        }
    }

    if (rtl_bpl.empty() && vcl_bpl.empty()) {
        return -1;
    }

    for (const BplVersionRec& rec : kDelphiBplVersions) {
        if (!rec.version) {
            break;
        }
        const IdrString expected_vcl = toLower(rec.vcl);
        if (!expected_vcl.empty() && expected_vcl != vcl_bpl) {
            continue;
        }
        if (!rec.rtl[0] && !vcl_bpl.empty()) {
            return rec.version;
        }
        const IdrString expected_rtl = toLower(rec.rtl);
        if (!expected_rtl.empty() && expected_rtl == rtl_bpl && expected_vcl == vcl_bpl) {
            return rec.version;
        }
    }
    return -1;
}

int scanDelphiVersionByKb(const PeImage& img,
                          const IdrString& kb_dir,
                          std::uint32_t tcontrol_inst_size_hint) {
    KnowledgeBase kb;
    ProcInfo proc_info;
    std::vector<DWord> flags(img.totalSize(), cfUndef);

    for (int v = 0; kDelphiVersions[v]; ++v) {
        const int version = kDelphiVersions[v];
        if (tcontrol_inst_size_hint == 0x190 && version != 2006 && version != 2007) {
            continue;
        }

        const IdrString kb_path = kb_dir + "/syskb" + std::to_string(version) + ".bin";
        if (!kb.Open(kb_path.c_str())) {
            continue;
        }

        const WORD module_id = kb.GetModuleID("System");
        if (module_id == 0xFFFF) {
            kb.Close();
            continue;
        }

        int idx = kb.GetProcIdx(module_id, "System");
        if (idx == -1) {
            kb.Close();
            continue;
        }

        ProcInfo* p_info = kb.GetProcInfo(kb.ProcOffsets[idx].NamId, INFO_DUMP, &proc_info);
        if (!p_info) {
            kb.Close();
            continue;
        }

        const int pos = kb.ScanCode(const_cast<Byte*>(img.code()), flags.data(), img.codeSize(), p_info);
        if (pos == -1) {
            kb.Close();
            continue;
        }

        if (version == 4 || version == 5) {
            idx = kb.GetProcIdx(module_id, "@HandleAnyException");
            if (idx != -1) {
                p_info = kb.GetProcInfo(kb.ProcOffsets[idx].NamId, INFO_DUMP, &proc_info);
                if (p_info && kb.ScanCode(const_cast<Byte*>(img.code()), flags.data(),
                                          img.codeSize(), p_info) != -1) {
                    kb.Close();
                    return version;
                }
            }
        } else if (version == 2006 || version == 2007) {
            idx = kb.GetProcIdx(module_id, "GetObjectClass");
            if (idx != -1) {
                p_info = kb.GetProcInfo(kb.ProcOffsets[idx].NamId, INFO_DUMP, &proc_info);
                if (p_info && kb.ScanCode(const_cast<Byte*>(img.code()), flags.data(),
                                          img.codeSize(), p_info) != -1) {
                    kb.Close();
                    return version;
                }
            }
        } else if (version == 2009 || version == 2010) {
            idx = kb.GetProcIdx(module_id, "@Halt0");
            if (idx != -1) {
                p_info = kb.GetProcInfo(kb.ProcOffsets[idx].NamId, INFO_DUMP, &proc_info);
                if (p_info && kb.ScanCode(const_cast<Byte*>(img.code()), flags.data(),
                                          img.codeSize(), p_info) != -1) {
                    kb.Close();
                    return version;
                }
            }
        } else {
            kb.Close();
            return version;
        }
        kb.Close();
    }
    return -1;
}

}  // namespace

int detectDelphiVersionRttiForTest(const Byte* image,
                                  std::uint32_t total_size,
                                  const std::vector<SegmentInfo>& segments,
                                  std::uint32_t code_base,
                                  std::uint32_t code_size) {
    return scanDelphiVersionByRtti(image, total_size, segments, code_base, code_size);
}

int PeImage::detectDelphiVersion(const IdrString& kb_dir) const {
    if (image_.empty()) {
        return -1;
    }

    std::uint32_t units_tab = 0;
    if (isExtendedInitTab(&units_tab)) {
        KnowledgeBase kb;
        ProcInfo proc_info;
        std::vector<DWord> flags(total_size_, cfUndef);

        struct KbProbe {
            const char* file;
            const char* proc;
            int version;
        };
        const KbProbe probes[] = {
            {"syskb2014.bin", "StringCopy", 2014},
            {"syskb2013.bin", "@FinalizeResStrings", 2013},
            {"syskb2012.bin", "@InitializeControlWord", 2012},
            {"syskb2011.bin", "ErrorAt", 2011},
        };

        for (const KbProbe& probe : probes) {
            const IdrString path = kb_dir + "/" + probe.file;
            if (!kb.Open(path.c_str())) {
                continue;
            }
            const WORD module_id = kb.GetModuleID("System");
            if (module_id == 0xFFFF) {
                kb.Close();
                continue;
            }
            const int idx = kb.GetProcIdx(module_id, probe.proc);
            if (idx == -1) {
                kb.Close();
                continue;
            }
            ProcInfo* p_info = kb.GetProcInfo(kb.ProcOffsets[idx].NamId, INFO_DUMP, &proc_info);
            if (p_info && kb.ScanCode(const_cast<Byte*>(code_), flags.data(), code_size_, p_info) != -1) {
                kb.Close();
                return probe.version;
            }
            kb.Close();
        }
        return 2010;
    }

    const int rtti_version =
        scanDelphiVersionByRtti(image_.data(), total_size_, segments_, code_base_, code_size_);
    if (rtti_version > 0) {
        return rtti_version;
    }

    if (!kb_dir.empty()) {
        const int kb_version = scanDelphiVersionByKb(*this, kb_dir, 0);
        if (kb_version > 0) {
            return kb_version;
        }
    }

    const int import_version = scanDelphiVersionByImports(import_modules_);
    if (import_version > 0) {
        return import_version;
    }

    const Byte* code = code_;
    for (std::uint32_t n = 0; n + 36 < code_size_; n += 4) {
        const std::uint32_t vmt_adr = *reinterpret_cast<const std::uint32_t*>(code + n);
        if (!isValidCodeAdr(segments_, vmt_adr)) {
            continue;
        }
        const std::uint32_t pos_adr = pos2Adr(static_cast<int>(n));
        if (pos_adr == vmt_adr - 0x34) {
            const std::uint32_t inst = *reinterpret_cast<const std::uint32_t*>(code + n + 28);
            if (inst && !isValidCodeAdr(segments_, inst)) {
                return 2;
            }
        } else if (pos_adr == vmt_adr - 0x40) {
            const std::uint32_t inst = *reinterpret_cast<const std::uint32_t*>(code + n + 36);
            if (inst && !isValidCodeAdr(segments_, inst)) {
                return 3;
            }
        } else if (pos_adr == vmt_adr - 0x58) {
            const std::uint32_t inst = *reinterpret_cast<const std::uint32_t*>(code + n + 36);
            if (inst && !isValidCodeAdr(segments_, inst)) {
                return 2009;
            }
        }
    }

    return -1;
}

}  // namespace idr
