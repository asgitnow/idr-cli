# IDR Modern（VCL-free CLI）

纯 C++17 重构版 IDR 核心，使用 **CMake** 构建，产物为 `idr-cli`（无 VCL、无 GUI）。

**定位**：供 **AI Agent / CI / 脚本** 无头调用——stdout 输出 JSON，stderr 输出进度，详见 [`docs/CLI_COMMANDS.md`](../docs/CLI_COMMANDS.md)。

> CLI 指令：[`docs/CLI_COMMANDS.md`](../docs/CLI_COMMANDS.md)  
> 测试样本：[`tests/fixtures/README.md`](tests/fixtures/README.md)  
> 原版 GUI 上游：[crypto2011/IDR](https://github.com/crypto2011/IDR)

---

## 前置依赖

| 工具 | 说明 |
|------|------|
| **CMake** ≥ 3.16 | 构建系统 |
| **C++17** | MSVC（Windows 生产）、Clang/GCC（macOS/Linux 开发/CI） |
| **Zydis** ≥ 4（全平台默认后端） | `brew install zydis` 或 `apt install libzydis-dev`；无系统包时 CMake FetchContent 拉取 |

**运行时**：

| 文件 | 用途 |
|------|------|
| `syskb{N}.bin` | 知识库（仓库根目录；测试常用 `syskb7.bin`） |
| `dis.dll` | 仅 `-DIDR_DISASM_BACKEND=win32` 时需要（旧版兼容） |

**反汇编后端**（`-DIDR_DISASM_BACKEND=win32|zydis`）：

| 平台 | 默认 | 说明 |
|------|------|------|
| 全平台 | `zydis` | 内置 Zydis，无需 `dis.dll` |
| 可选 | `win32` | 加载 `dis.dll`（与旧版 Idr.exe 一致） |

---

## 快速构建

```bash
# 仓库根目录
cmake -S modern -B modern/build -DCMAKE_BUILD_TYPE=Release
cmake --build modern/build --config Release -j
./modern/build/idr-cli --version
```

**一键 CI**（configure + build + ctest）：

```bash
./scripts/ci-modern.sh
```

Windows（MSVC，推荐 **Win32** 以分析 32 位 Delphi PE）：

```powershell
.\scripts\ci-modern.ps1 -Arch Win32
```

Legacy `dis.dll` backend（可选）：

```powershell
cmake -S modern -B modern/build-win32 -A Win32 -DIDR_DISASM_BACKEND=win32
```

### 常用 CLI

```bash
idr-cli analyze app.exe --version 7 --kb-dir /path/to/IDR-repo
idr-cli info    app.exe --quick --kb-dir .
idr-cli export  app.exe --format lst,idc,pas --out ./out --kb-dir .
```

stdout：JSON 摘要（`analyze` / `info`）；进度与错误：stderr。

---

## 目录结构

```
modern/
├── CMakeLists.txt
├── cmake/CompilerWarnings.cmake
├── include/idr/          # 公共 API
├── src/
│   ├── core/ disasm/ kb/ info/ pe/
│   ├── analyze/ decompile/ export/ cli/
├── tests/                # CTest（30 项）
└── build/                # 本地构建（gitignore）
```

---

## 打包发布

```bash
./scripts/ci-modern.sh
./scripts/package-idr-cli.sh    # → dist/idr-cli-<platform>-<version>.zip
```

Windows：`.\scripts\package-idr-cli.ps1`

可选：构建 `idr_bridge` 目标生成 `idr_modern.dll`（供外部 GUI 集成，本公开发布仓库以 CLI 为主）。

---

## 性能

见 [`docs/BENCHMARK.md`](../docs/BENCHMARK.md)。
