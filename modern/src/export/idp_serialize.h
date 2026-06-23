#pragma once

#include "idr/info.h"

#include <cstdio>
#include <vector>

namespace idr {
namespace export_fmt {
namespace idp_detail {

constexpr int kIdpMagicLen = 12;
extern const char kIdpMagic[kIdpMagicLen + 1];

constexpr int kUserKnowledgeBase = 0x80000000;
constexpr int kSourceLibrary = 0x40000000;

struct IdpWriteCtx {
    int max_buf_len = 0;
};

class IdpReader {
public:
    explicit IdpReader(FILE* file);

    bool readRaw(void* dst, std::size_t size);
    bool readInt32(int* value);
    bool readDword(std::uint32_t* value);
    bool readByte(std::uint8_t* value);
    bool readString(IdrString* value);
    bool readInfoRec(std::uint8_t kind, InfoRec* rec);
    bool skipTreeNode();

    FILE* file() const { return file_; }
    int maxBufLen() const { return max_buf_len_; }

private:
    FILE* file_;
    std::vector<char> buf_;
    int max_buf_len_ = 256;
};

struct IdpTreeNode {
    IdrString text;
    std::vector<IdpTreeNode> children;
};

int countIdpTreeNodes(const IdpTreeNode& node);
bool writeIdpTreeNode(FILE* out, const IdpTreeNode& node, IdpWriteCtx* ctx);

bool writeRaw(FILE* out, const void* data, std::size_t size);
bool writeInt32(FILE* out, int value);
bool writeDword(FILE* out, std::uint32_t value);
bool writeByte(FILE* out, std::uint8_t value);
bool writeString(FILE* out, const IdrString& value, IdpWriteCtx* ctx);
bool writeInfoRec(FILE* out, InfoRec& rec, IdpWriteCtx* ctx);

}  // namespace idp_detail
}  // namespace export_fmt
}  // namespace idr
