#include "idr/kb.h"

#include "kb/kb_util.h"

#include <cassert>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

std::string kb_path(const char* name) {
    const char* root = std::getenv("IDR_REPO_ROOT");
#ifdef IDR_REPO_ROOT
    if (!root || !*root) {
        root = IDR_REPO_ROOT;
    }
#else
    if (!root || !*root) {
        root = "../..";
    }
#endif
    return std::string(root) + "/" + name;
}

void test_open_syskb7() {
    idr::KnowledgeBase kb;
    const std::string path = kb_path("syskb7.bin");
    assert(kb.Open(path.c_str()));
    assert(kb.ModuleCount > 0);
    assert(kb.Version == 2);
    std::cout << "syskb7 ModuleCount=" << kb.ModuleCount << '\n';
}

void test_module_name_system() {
    idr::KnowledgeBase kb;
    const std::string path = kb_path("syskb7.bin");
    assert(kb.Open(path.c_str()));
    const std::uint16_t mod_id = kb.GetModuleID("system");
    assert(mod_id != 0xFFFF);
    const idr::IdrString name = kb.GetModuleName(mod_id);
    assert(idr::idr_stricmp(name.c_str(), "system") == 0);
    std::cout << "system module id=" << mod_id << '\n';
}

void test_proc_info_by_name() {
    idr::KnowledgeBase kb;
    const std::string path = kb_path("syskb7.bin");
    assert(kb.Open(path.c_str()));
    idr::ProcInfo info;
    int idx = -1;
    idr::ProcInfo* res =
        kb.GetProcInfo(const_cast<char*>("CloseHandle"), INFO_DUMP | INFO_ARGS, &info, &idx);
    assert(res != nullptr);
    assert(res != reinterpret_cast<idr::ProcInfo*>(-1));
    assert(idx >= 0);
    assert(idr::idr_stricmp(info.ProcName.c_str(), "CloseHandle") == 0);
    assert(info.DumpSz > 0);
    assert(info.Dump != nullptr);
    std::cout << "CloseHandle module=" << kb.GetModuleName(info.ModuleID)
              << " dumpSz=" << info.DumpSz << " args=" << info.ArgsNum << '\n';
}

void test_match_code_self() {
    idr::KnowledgeBase kb;
    const std::string path = kb_path("syskb7.bin");
    assert(kb.Open(path.c_str()));
    idr::ProcInfo info;
    int idx = -1;
    assert(kb.GetProcInfo(const_cast<char*>("CloseHandle"), INFO_DUMP, &info, &idx));
    std::vector<std::uint8_t> buf(info.DumpSz + 64, 0x90);
    std::memcpy(buf.data(), info.Dump, info.DumpSz);
    assert(idr::MatchCode(buf.data(), &info));
    buf[0] ^= 0xFF;
    assert(!idr::MatchCode(buf.data(), &info));
}

void test_scan_code() {
    idr::KnowledgeBase kb;
    const std::string path = kb_path("syskb7.bin");
    assert(kb.Open(path.c_str()));
    idr::ProcInfo info;
    int idx = -1;
    assert(kb.GetProcInfo(const_cast<char*>("CloseHandle"), INFO_DUMP, &info, &idx));
    std::vector<std::uint8_t> code(info.DumpSz + 32, 0x90);
    std::vector<std::uint32_t> flags(code.size(), 0);
    const int pos = static_cast<int>(info.DumpSz);
    std::memcpy(code.data() + pos, info.Dump, info.DumpSz);
    const int found = kb.ScanCode(code.data(), flags.data(), static_cast<idr::DWORD>(code.size()), &info);
    assert(found == pos);
    std::cout << "ScanCode found at " << found << '\n';
}

void test_syskb2() {
    idr::KnowledgeBase kb;
    const std::string path = kb_path("syskb2.bin");
    assert(kb.Open(path.c_str()));
    assert(kb.ModuleCount > 0);
    std::cout << "syskb2 ModuleCount=" << kb.ModuleCount << '\n';
}

}  // namespace

int main() {
    test_open_syskb7();
    test_module_name_system();
    test_proc_info_by_name();
    test_match_code_self();
    test_scan_code();
    test_syskb2();
    std::cout << "kb tests ok\n";
    return 0;
}
