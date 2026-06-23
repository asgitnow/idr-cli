#pragma once

#include "export/idc_bridge.h"
#include "idr/analyze.h"

#include <cstdio>
#include <string>
#include <vector>

namespace idr {
namespace export_fmt {

struct RepNameInfo {
    int index{};
    int counter{};
};

class IdcWriter {
public:
    friend bool writeIdc(analyze::AnalyzeContext& ctx, const std::string& path, int split_size,
                         std::size_t max_output_bytes);

    IdcWriter(analyze::AnalyzeContext& ctx, FILE* idc_f, int split_size,
              std::size_t max_output_bytes = 0);
    ~IdcWriter() = default;

    void newIdcPart(FILE* idc_f);
    void deleteName(int pos);
    int makeByte(int pos);
    int makeWord(int pos);
    int makeDword(int pos);
    int makeQword(int pos);
    int makeArray(int pos, int num);
    int makeShortString(int pos);
    int makeCString(int pos);
    void makeLString(int pos);
    void makeWString(int pos);
    void makeUString(int pos);
    int makeCode(int pos);
    void makeFunction(DWord adr);
    void makeComment(int pos, const IdrString& text);
    int outputAttrData(int pos);
    void outputHeaderFull();
    void outputHeaderShort();
    int outputRTTIHeader(Byte kind, int pos);
    void outputRTTIInteger(Byte kind, int pos);
    void outputRTTIChar(Byte kind, int pos);
    void outputRTTIEnumeration(Byte kind, int pos, DWord adr);
    void outputRTTIFloat(Byte kind, int pos);
    void outputRTTIString(Byte kind, int pos);
    void outputRTTISet(Byte kind, int pos);
    void outputRTTIClass(Byte kind, int pos);
    void outputRTTIMethod(Byte kind, int pos);
    void outputRTTIWChar(Byte kind, int pos);
    void outputRTTILString(Byte kind, int pos);
    void outputRTTIWString(Byte kind, int pos);
    void outputRTTIVariant(Byte kind, int pos);
    void outputRTTIArray(Byte kind, int pos);
    void outputRTTIRecord(Byte kind, int pos);
    void outputRTTIInterface(Byte kind, int pos);
    void outputRTTIInt64(Byte kind, int pos);
    void outputRTTIDynArray(Byte kind, int pos);
    void outputRTTIUString(Byte kind, int pos);
    void outputRTTIClassRef(Byte kind, int pos);
    void outputRTTIPointer(Byte kind, int pos);
    void outputRTTIProcedure(Byte kind, int pos);
    void outputVMT(int pos, InfoRec* rec_n);
    int outputVMTHeader(int pos, const IdrString& vmt_name);
    void outputIntfTable(int pos);
    void outputIntfVTable(int pos, DWord stop_adr);
    void outputAutoTable(int pos);
    void outputAutoPTable(int pos);
    void outputInitTable(int pos);
    void outputFieldTable(int pos);
    void outputFieldTTable(int pos);
    void outputMethodTable(int pos);
    void outputVmtMethodEntry(int pos);
    int outputVmtMethodEntryTail(int pos);
    void outputDynamicTable(int pos);
    void outputResString(int pos, InfoRec* rec_n);
    int outputProc(int pos, InfoRec* rec_n, bool imp);
    void outputData(int pos, InfoRec* rec_n);

    int currentBytes() const { return current_bytes_; }
    bool overOutputLimit() const {
        return max_output_bytes_ > 0 && static_cast<std::size_t>(current_bytes_) >= max_output_bytes_;
    }

private:
    const Byte* code() const { return ctx_.code(); }
    DWord codeBase() const { return ctx_.codeBase(); }
    int delphiVersion() const { return ctx_.delphiVersion(); }
    disasm::MDisasm& disasm() { return ctx_.disasm(); }
    DWord pos2Adr(int pos) const { return ctx_.pos2Adr(pos); }
    int adr2Pos(DWord adr) const { return ctx_.adr2Pos(adr); }
    bool isFlagSet(DWord flag, int pos) const { return ctx_.isFlagSet(flag, pos); }
    int procSize(DWord adr) { return ctx_.getProcSize(adr); }
    bool isValidImageAdr(DWord adr) const { return ctx_.isValidImageAdr(adr); }
    bool isValidCodeAdr(DWord adr) const { return ctx_.isValidCodeAdr(adr); }
    InfoRec* infoAtPos(int pos) { return ctx_.getInfoRec(pos); }

    int nameIndex(const IdrString& name) const;
    RepNameInfo* getNameInfo(int idx);

    bool posInRange(int pos) const {
        return pos >= 0 && pos < static_cast<int>(ctx_.totalSize());
    }

    // Cap loop counts from PE data to avoid runaway IDC output on bad analysis.
    int sanitizeCount(DWord count, int pos, int bytes_per_item = 4) const {
        if (!posInRange(pos)) {
            return 0;
        }
        const int remaining = static_cast<int>(ctx_.totalSize()) - pos;
        int max_by_size = remaining / bytes_per_item;
        if (max_by_size < 0) {
            max_by_size = 0;
        }
        const int c = static_cast<int>(count);
        if (c < 0) {
            return 0;
        }
        if (c > 4096) {
            return 4096;
        }
        if (c > max_by_size) {
            return max_by_size;
        }
        return c;
    }

    analyze::AnalyzeContext& ctx_;
    FILE* idc_f_{};
    IdrString unit_name_;
    IdrString item_name_;
    std::vector<IdrString> names_;
    std::vector<RepNameInfo> repeated_;
    int split_size_{};
    int current_part_no_{1};
    int current_bytes_{};
    std::size_t max_output_bytes_{};
};

}  // namespace export_fmt
}  // namespace idr