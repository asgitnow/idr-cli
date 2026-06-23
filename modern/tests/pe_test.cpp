#include "idr/pe.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

int fail(const char* msg) {
    std::fprintf(stderr, "pe_test FAIL: %s\n", msg);
    return 1;
}

std::string repoRoot() {
#ifdef IDR_REPO_ROOT
    return IDR_REPO_ROOT;
#else
    return "..";
#endif
}

bool buildSyntheticDelphi7Image(std::vector<idr::Byte>* image,
                                std::vector<SegmentInfo>* segments,
                                std::uint32_t* code_base) {
    if (!image || !segments || !code_base) {
        return false;
    }

    image->assign(0x1000, 0);
    *code_base = 0x00401000;
    SegmentInfo seg{};
    seg.Start = *code_base;
    seg.Size = static_cast<idr::DWord>(image->size());
    seg.Name = ".text";
    segments->push_back(seg);

    const std::size_t tcontrol_off = 0x100;
    (*image)[tcontrol_off + 0] = 7;
    (*image)[tcontrol_off + 1] = 8;
    std::memcpy(image->data() + tcontrol_off + 2, "TControl", 8);
    const std::uint32_t tcontrol_vmt = *code_base + 0x200;
    std::memcpy(image->data() + tcontrol_off + 10, &tcontrol_vmt, 4);
    const std::uint32_t tcontrol_inst = 0x15C;
    std::memcpy(image->data() + 0x200 - 0x28, &tcontrol_inst, 4);

    const std::size_t tform_off = 0x300;
    (*image)[tform_off + 0] = 7;
    (*image)[tform_off + 1] = 5;
    std::memcpy(image->data() + tform_off + 2, "TForm", 5);
    const std::uint32_t tform_vmt = *code_base + 0x400;
    std::memcpy(image->data() + tform_off + 7, &tform_vmt, 4);
    const std::uint32_t tform_inst = 0x2F8;
    std::memcpy(image->data() + 0x400 - 0x28, &tform_inst, 4);

    return true;
}

int testDelphi7RttiDetection() {
    std::vector<idr::Byte> image;
    std::vector<SegmentInfo> segments;
    std::uint32_t code_base = 0;
    if (!buildSyntheticDelphi7Image(&image, &segments, &code_base)) {
        return fail("buildSyntheticDelphi7Image");
    }

    const int version = idr::detectDelphiVersionRttiForTest(
        image.data(), static_cast<idr::DWord>(image.size()), segments, code_base,
        static_cast<idr::DWord>(image.size()));
    if (version != 7) {
        return fail("Delphi7 RTTI pattern should return 7");
    }
    return 0;
}

int testSyntheticUnitsDirect() {
    idr::PeImage pe;
    const std::string path = repoRoot() + "/bin/Idr.exe";
    idr::PeLoadOptions opts{};
    opts.resolve_delphi_entry = false;
    if (!pe.loadFromFile(path, opts)) {
        return fail("load Idr.exe");
    }

    const auto units = pe.loadUnits(7, "Idr.exe");
    if (units.empty()) {
        return fail("loadUnits should return at least one unit");
    }
    return 0;
}

int testIdrExePeLoad() {
    idr::PeImage pe;
    const std::string path = repoRoot() + "/bin/Idr.exe";
    idr::PeLoadOptions opts{};
    opts.resolve_delphi_entry = false;
    if (!pe.loadFromFile(path, opts)) {
        return fail("loadFromFile Idr.exe");
    }

    if (pe.imageBase() != 0x00400000) {
        return fail("unexpected ImageBase");
    }
    if (pe.entryPoint() == 0) {
        return fail("entry point missing");
    }
    if (pe.segments().empty()) {
        return fail("sections missing");
    }
    if (pe.imports().empty()) {
        return fail("imports missing");
    }
    if (pe.resourceSectionBytes() == 0) {
        return fail("resource section not loaded");
    }
    if (pe.codeSize() == 0) {
        return fail("code size zero");
    }
    return 0;
}

int testIdrExeDfmResources() {
    idr::PeImage pe;
    const std::string path = repoRoot() + "/bin/Idr.exe";
    idr::PeLoadOptions opts{};
    opts.resolve_delphi_entry = false;
    if (!pe.loadFromFile(path, opts)) {
        return fail("loadFromFile for DFM test");
    }

    const auto forms = pe.enumDfmResources();
    if (forms.empty()) {
        return fail("expected form resources in Idr.exe");
    }

    bool has_main = false;
    for (const idr::PeDfmResource& form : forms) {
        if (form.name.find("TFMAIN") != std::string::npos) {
            has_main = true;
            break;
        }
    }
    if (!has_main) {
        return fail("TFMAIN form resource not found");
    }
    return 0;
}

}  // namespace

int main() {
    if (testDelphi7RttiDetection() != 0) {
        return 1;
    }
    if (testIdrExePeLoad() != 0) {
        return 1;
    }
    if (testSyntheticUnitsDirect() != 0) {
        return 1;
    }
    if (testIdrExeDfmResources() != 0) {
        return 1;
    }
    std::fprintf(stderr, "pe_test OK\n");
    return 0;
}
