# idr-cli

**idr-cli** 是 [IDR (Interactive Delphi Reconstructor)](https://github.com/crypto2011/IDR) 的现代化命令行版本：纯 C++17、CMake 构建、无 VCL/GUI，可在 Windows / macOS / Linux 上分析 Delphi 2–XE4 编译的 PE 文件。

## 预编译包（本 fork）

上游 [`ajsb85/idr-cli`](https://github.com/ajsb85/idr-cli) 不提供预编译二进制，需自行 CMake 构建；本仓库 [`asgitnow/idr-cli`](https://github.com/asgitnow/idr-cli) 是提供**多平台预编译包**的 fork：

- GitHub Actions（`.github/workflows/release.yml`）构建 `win-x64` / `win-x86` / `linux-x64` 三个平台的 Release 包，内含 `idr-cli` 可执行文件、`syskb*.bin` 知识库、`docs/CLI_COMMANDS.md` 与 `LICENSE`；`macos-arm64` 可在手动触发时勾选 `include_macos` 另建（公共 runner 常排队）。
- 推送 `v*` 标签自动发布 `win-x64` / `win-x86` / `linux-x64` 到 Releases；macOS 成功后也会在标签构建中附带资产。
- 手动 `workflow_dispatch` 勾选 `include_macos` 可补建 macOS 包；填 `release_tag` 可直接把 macOS 包附加到已有 Release（`gh release upload --clobber`）。
- 下载解压后直接运行 `idr-cli analyze <file> --kb-dir <解压目录>`，无需安装 CMake/Zydis。

## 设计目标：供 AI Agent 调用

本工具**主要面向 AI Agent / 自动化脚本**，而不是交互式人工反编译：

| 特性 | 说明 |
|------|------|
| **无 GUI** | 纯 CLI，适合 shell / CI / Agent 工具链 |
| **stdout = JSON** | `analyze` / `info` 成功时输出结构化 JSON，便于 Agent 解析 |
| **stderr = 日志** | 进度 `INFO:`、错误 `ERROR:`，与结果流分离 |
| **子命令稳定** | `analyze` · `info` · `export` · `help`，参数见 [`docs/CLI_COMMANDS.md`](docs/CLI_COMMANDS.md) |
| **可脚本化** | 指定 `--kb-dir`、`--out`、`--format`，一次调用完成分析或导出 |

**Agent 典型流程**：

```bash
# 1. 快速探测 PE
idr-cli info target.exe --quick --kb-dir .

# 2. 全量分析，读 stdout JSON
idr-cli analyze target.exe --version 7 --kb-dir .

# 3. 导出反汇编 / IDA 脚本 / Delphi 骨架
idr-cli export target.exe --format lst,idc --out ./out --kb-dir .
```

对 AI 说「分析这个 Delphi EXE」时，Agent 应优先查 [`docs/CLI_COMMANDS.md`](docs/CLI_COMMANDS.md) 中的参数与输出约定。

## 功能

| 命令 | 说明 |
|------|------|
| `analyze` | 静态分析 EXE/DLL，stdout 输出 JSON 摘要 |
| `info` | 快速 PE / `.idp` 信息 |
| `export` | 导出 `lst` / `idc` / `pas` / `idp` |

完整参数见 [`docs/CLI_COMMANDS.md`](docs/CLI_COMMANDS.md)。

## 快速开始

**依赖**：CMake ≥ 3.16、C++17 编译器、Zydis ≥ 4（`brew install zydis` / `apt install libzydis-dev`；无系统包时 CMake 自动 FetchContent）。

```bash
cmake -S modern -B modern/build -DCMAKE_BUILD_TYPE=Release
cmake --build modern/build --config Release -j
./modern/build/idr-cli --version

# 分析（需仓库根目录的 syskb*.bin）
./modern/build/idr-cli analyze bin/Idr.exe --version 7 --kb-dir .
./modern/build/idr-cli export  bin/Idr.exe --format lst,idc --out ./out --kb-dir .
```

**一键 CI**（configure + build + ctest）：

```bash
./scripts/ci-modern.sh
```

Windows（MSVC Win32，推荐分析 32 位 Delphi PE）：

```powershell
.\scripts\ci-modern.ps1 -Arch Win32
```

打包 zip：

```bash
./scripts/package-idr-cli.sh
```

更多说明：[`modern/README.md`](modern/README.md) · Windows 部署 [`docs/WINDOWS_DEPLOY.md`](docs/WINDOWS_DEPLOY.md)

## 目录结构

```
modern/          # idr-cli 源码（CMake）
docs/            # CLI 指令、部署、性能说明
scripts/         # ci-modern、package-idr-cli
bin/Idr.exe      # 测试用 Delphi 7 样本 PE
syskb*.bin       # Delphi 版本知识库（运行时必需）
```

## 与原版 IDR GUI

本仓库**仅包含** modern CLI 栈。原版 Borland C++ Builder GUI（`Idr.exe` + VCL）仍见上游 IDR 项目；此处 `bin/Idr.exe` 仅作回归测试样本。

默认反汇编后端为内置 **Zydis**，无需 `dis.dll`；可选 `-DIDR_DISASM_BACKEND=win32` 以兼容旧版 `dis.dll`。

## License

本仓库根目录 [`LICENSE`](LICENSE) 为 **MIT License**，版权归属 **crypto (2006–2018)**——与 [原版 IDR 上游仓库](https://github.com/crypto2011/IDR) 相同。

| 项 | 说明 |
|----|------|
| **许可类型** | MIT — 可自由使用、修改、分发（保留版权声明即可） |
| **原作者** | [crypto2011/IDR](https://github.com/crypto2011/IDR) — Interactive Delphi Reconstructor（BCB/VCL GUI） |
| **本仓库** | 在上游算法与知识库基础上移植的 **VCL-free CLI**（`modern/`）；不包含原版 GUI 源码 |
| **知识库** | `syskb*.bin` 随 IDR 项目分发，与上游同源 |
| **测试样本** | `bin/Idr.exe` 为 Delphi 7 版 IDR 自身 PE，用于回归测试（见 [`modern/tests/fixtures/README.md`](modern/tests/fixtures/README.md)） |

本仓库为 idr-cli 独立发布；完整 GUI 源码与历史提交见上游 [crypto2011/IDR](https://github.com/crypto2011/IDR)。
