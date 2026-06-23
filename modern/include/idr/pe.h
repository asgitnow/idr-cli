#pragma once

// PE32 loader and Delphi-specific helpers (Phase 5: T-050..T-054).

#include "idr/platform.h"
#include "idr/types.h"

#include <cstdint>
#include <vector>

namespace idr {

struct PeLoadOptions {
    bool load_exports = true;
    bool load_imports = true;
    bool resolve_delphi_entry = true;
    int delphi_version_hint = 0;
    bool require_init_table = false;
};

struct PeDfmResource {
    IdrString name;
    IdrString type_name;
    std::uint32_t size{};
    std::uint32_t data_offset{};  // offset in PeImage::resourceSectionBytes() buffer
};

class PeImage {
public:
    bool loadFromFile(const IdrString& path, const PeLoadOptions& opts = {});
    void clear();

    IdrString sourcePath() const { return source_path_; }
    std::uint32_t imageBase() const { return image_base_; }
    std::uint32_t entryPoint() const { return entry_point_; }
    std::uint32_t codeBase() const { return code_base_; }
    std::uint32_t codeSize() const { return code_size_; }
    std::uint32_t codeStart() const { return code_start_; }
    std::uint32_t imageSize() const { return image_size_; }
    std::uint32_t totalSize() const { return total_size_; }
    bool isBcb() const { return bcb_; }

    const std::vector<SegmentInfo>& segments() const { return segments_; }
    const std::vector<ExportNameRec>& exports() const { return exports_; }
    const std::vector<ImportNameRec>& imports() const { return imports_; }
    const std::vector<IdrString>& importModules() const { return import_modules_; }

    const Byte* image() const { return image_.data(); }
    const Byte* code() const { return code_; }

    bool isValidImageAdr(std::uint32_t adr) const;
    int adr2Pos(std::uint32_t adr) const;
    std::uint32_t pos2Adr(int pos) const;

    bool importsValid(std::uint32_t imp_rva, std::uint32_t imp_size) const;
    bool isExtendedInitTab(std::uint32_t* units_tab = nullptr) const;
    std::uint32_t evaluateInitTable() const;

    int detectDelphiVersion(const IdrString& kb_dir) const;

    std::vector<UnitRec> getUnits(int delphi_version, const IdrString& dpr_name = "") const;
    std::vector<UnitRec> getUnits2(const IdrString& dpr_name = "") const;
    std::vector<UnitRec> getBcbUnits(const IdrString& dpr_name = "") const;
    std::vector<UnitRec> loadUnits(int delphi_version, const IdrString& dpr_name = "") const;

    std::vector<PeDfmResource> enumDfmResources() const;
    std::vector<Byte> readDfmBlob(const PeDfmResource& form) const;
    std::size_t resourceSectionBytes() const { return rsrc_data_.size(); }

    // Restore PE view from an IDR project snapshot (no PE file on disk).
    bool adoptIdpSnapshot(std::vector<Byte> image,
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
                          std::uint32_t total_size);

private:
    bool loadMappedImage(const std::vector<Byte>& file_data, const PeLoadOptions& opts);
    bool loadExports(std::uint32_t exp_rva);
    bool loadImports(std::uint32_t imp_rva, std::uint32_t imp_size);
    bool resolveDelphiEntryPoint(std::uint32_t header_ep_rva);
    int estimateProcSize(std::uint32_t from_adr) const;

    IdrString source_path_;
    std::vector<Byte> file_data_;
    std::vector<Byte> image_;
    std::vector<Byte> rsrc_data_;
    std::vector<SegmentInfo> segments_;
    std::vector<ExportNameRec> exports_;
    std::vector<ImportNameRec> imports_;
    std::vector<IdrString> import_modules_;

    std::uint32_t image_base_{};
    std::uint32_t entry_point_{};
    std::uint32_t code_base_{};
    std::uint32_t code_start_{};
    std::uint32_t code_size_{};
    std::uint32_t image_size_{};
    std::uint32_t total_size_{};
    std::uint32_t rsrc_rva_{};
    bool bcb_{false};
    const Byte* code_{nullptr};
    std::vector<PeDfmResource> idp_forms_;
    std::vector<Byte> idp_form_blobs_;
};

// Used by pe_test for synthetic RTTI buffers (T-052).
int detectDelphiVersionRttiForTest(const Byte* image,
                                   std::uint32_t total_size,
                                   const std::vector<SegmentInfo>& segments,
                                   std::uint32_t code_base,
                                   std::uint32_t code_size);

}  // namespace idr
