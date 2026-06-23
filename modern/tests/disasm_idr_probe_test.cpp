// Win32 probe: disassemble Idr.exe entry + proc starts like ScanCode step 5.
#include <idr/disasm.h>
#include <idr/pe.h>

#include <cstdio>
#include <cstdlib>

#ifdef _WIN32
#include <windows.h>
#endif

namespace {

int probeProc(idr::disasm::MDisasm& dis, const idr::PeImage& pe, idr::DWord from_adr, int max_steps) {
    const int from_pos = pe.adr2Pos(from_adr);
    if (from_pos < 0) {
        std::fprintf(stderr, "skip invalid adr %08X\n", from_adr);
        return 0;
    }

    int cur_pos = from_pos;
    idr::DWord cur_adr = from_adr;
    const idr::DWord limit = pe.codeBase() + pe.totalSize();
    int steps = 0;

    while (cur_adr < limit && steps < max_steps) {
        const int remaining = static_cast<int>(pe.totalSize()) - cur_pos;
        if (remaining <= 0) {
            break;
        }
        const int max_bytes = remaining < 0x64 ? remaining : 0x64;

        idr::disasm::DisInfo info{};
        const int len = dis.Disassemble(const_cast<idr::Byte*>(pe.code()) + cur_pos,
                                        static_cast<std::int64_t>(cur_adr), &info, nullptr, max_bytes);
        if (len <= 0 || len > remaining) {
            std::fprintf(stderr, "FAIL dis at %08X pos=%d len=%d remaining=%d\n", cur_adr, cur_pos, len,
                         remaining);
            return 1;
        }
        if (steps < 3) {
            std::fprintf(stderr, "  ok %08X: %s len=%d\n", cur_adr, info.Mnem, len);
        }
        if (info.Ret) {
            break;
        }
        cur_pos += len;
        cur_adr += len;
        ++steps;
    }
    std::fprintf(stderr, "proc %08X done steps=%d\n", from_adr, steps);
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    const char* path = argc > 1 ? argv[1] : "C:\\IDR\\Idr.exe";
    const int version = argc > 2 ? std::atoi(argv[2]) : 7;

    idr::PeImage pe;
    idr::PeLoadOptions pe_opts{};
    pe_opts.resolve_delphi_entry = false;
    pe_opts.delphi_version_hint = version;
    if (!pe.loadFromFile(path, pe_opts)) {
        std::fprintf(stderr, "load failed: %s\n", path);
        return 1;
    }

#ifdef _WIN32
    SetDllDirectoryA("C:\\IDR");
#endif

    idr::disasm::MDisasm dis;
    if (!dis.Init()) {
        std::fprintf(stderr, "disasm Init failed\n");
        return 1;
    }

    std::fprintf(stderr, "entry=%08X codeSize=%u totalSize=%u\n", pe.entryPoint(), pe.codeSize(),
                 pe.totalSize());

    if (probeProc(dis, pe, pe.entryPoint(), 10000) != 0) {
        return 2;
    }

    int proc_count = 0;
    for (int n = 0; n < static_cast<int>(pe.codeSize()); ++n) {
        if (n > 0 && n % 500000 == 0) {
            std::fprintf(stderr, "scan pos=%d procs=%d\n", n, proc_count);
        }
        // Simulate cfProcStart at every 16-byte aligned push pattern is too heavy;
        // just test first few KB like early ScanCode would after entry proc marks starts.
    }

    std::fprintf(stderr, "probe OK\n");
    return 0;
}
