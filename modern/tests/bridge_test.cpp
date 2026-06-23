#include "idr/bridge.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#if defined(_WIN32)
#  include <windows.h>
#else
#  include <dlfcn.h>
#endif

namespace {

std::string repoRoot() {
#ifdef IDR_REPO_ROOT
    return IDR_REPO_ROOT;
#else
    const char* env = std::getenv("IDR_REPO_ROOT");
    return env ? env : "..";
#endif
}

using version_fn = const char* (*)();
using analyze_fn = int (*)(const char*, int, const char*, int, int, char*, int, idr_bridge_progress_fn, void*);
using run_fn = int (*)(const char*, int, const char*, const char*, unsigned, int, int, char*, int,
                       idr_bridge_progress_fn, void*);

#if defined(_WIN32)
using module_handle = HMODULE;
module_handle loadModule(const std::string& path) {
    return LoadLibraryA(path.c_str());
}
void* getSymbol(module_handle mod, const char* name) {
    return reinterpret_cast<void*>(GetProcAddress(mod, name));
}
void closeModule(module_handle mod) {
    FreeLibrary(mod);
}
#else
using module_handle = void*;
module_handle loadModule(const std::string& path) {
    return dlopen(path.c_str(), RTLD_NOW);
}
void* getSymbol(module_handle mod, const char* name) {
    return dlsym(mod, name);
}
void closeModule(module_handle mod) {
    dlclose(mod);
}
#endif

std::string bridgeLibraryPath() {
    if (const char* env = std::getenv("IDR_BRIDGE_LIBRARY")) {
        return env;
    }
#ifdef IDR_BRIDGE_LIB_NAME
    return IDR_BRIDGE_LIB_NAME;
#else
    return "libidr_modern.dylib";
#endif
}

bool fileExists(const std::string& path) {
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) {
        return false;
    }
    std::fclose(f);
    return true;
}

}  // namespace

int main() {
    const std::string lib_path = bridgeLibraryPath();
    module_handle mod = loadModule(lib_path);
    if (!mod) {
        std::fprintf(stderr, "FAIL: cannot load bridge library: %s\n", lib_path.c_str());
        return 1;
    }

    auto version = reinterpret_cast<version_fn>(getSymbol(mod, "idr_bridge_version"));
    auto analyze = reinterpret_cast<analyze_fn>(getSymbol(mod, "idr_bridge_analyze"));
    auto run = reinterpret_cast<run_fn>(getSymbol(mod, "idr_bridge_run"));
    if (!version || !analyze || !run) {
        std::fprintf(stderr, "FAIL: missing bridge exports\n");
        closeModule(mod);
        return 1;
    }

    const char* ver = version();
    if (!ver || std::strlen(ver) == 0) {
        std::fprintf(stderr, "FAIL: empty version\n");
        closeModule(mod);
        return 1;
    }
    std::fprintf(stderr, "bridge version: %s\n", ver);

    const std::string pe = repoRoot() + "/bin/Idr.exe";
    char json[4096]{};
    const int n = analyze(pe.c_str(), 7, repoRoot().c_str(), 1, 19, json, static_cast<int>(sizeof(json)), nullptr,
                          nullptr);
    if (n <= 0) {
        std::fprintf(stderr, "FAIL: analyze returned %d: %s\n", n, json);
        closeModule(mod);
        return 1;
    }
    if (std::strstr(json, "\"status\": \"ok\"") == nullptr) {
        std::fprintf(stderr, "FAIL: unexpected JSON: %s\n", json);
        closeModule(mod);
        return 1;
    }

#ifdef IDR_BRIDGE_E2E_OUT
    const std::string out_dir = IDR_BRIDGE_E2E_OUT;
#else
    const std::string out_dir = repoRoot() + "/modern/build/bridge_e2e_out";
#endif
    std::memset(json, 0, sizeof(json));
    const int rn = run(pe.c_str(), 7, repoRoot().c_str(), out_dir.c_str(), IDR_BRIDGE_EXPORT_LST, 1, 19, json,
                       static_cast<int>(sizeof(json)), nullptr, nullptr);
    if (rn <= 0) {
        std::fprintf(stderr, "FAIL: run export returned %d: %s\n", rn, json);
        closeModule(mod);
        return 1;
    }
    if (std::strstr(json, "\"exports\"") == nullptr) {
        std::fprintf(stderr, "FAIL: export JSON missing exports: %s\n", json);
        closeModule(mod);
        return 1;
    }

    const std::string lst_path = out_dir + "/Idr.lst";
    if (!fileExists(lst_path)) {
        std::fprintf(stderr, "FAIL: LST not written: %s\n", lst_path.c_str());
        closeModule(mod);
        return 1;
    }

    closeModule(mod);
    std::fprintf(stderr, "bridge_test OK\n");
    return 0;
}
