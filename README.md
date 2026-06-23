# idr-cli

**idr-cli** 是 [IDR (Interactive Delphi Reconstructor)](https://github.com/crypto2011/IDR) 的现代化命令行版本：纯 C++17、CMake 构建、无 VCL/GUI，可在 Windows / macOS / Linux 上分析 Delphi 2–XE4 编译的 PE 文件。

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

See [LICENSE](LICENSE).
