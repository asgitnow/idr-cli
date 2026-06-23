# Test fixtures（modern / CTest）

本目录及仓库根目录下的二进制文件为 **idr-cli** 集成测试所用样本。

## 与原版 IDR 的关系

| 项 | 说明 |
|----|------|
| **原作者仓库** | [crypto2011/IDR](https://github.com/crypto2011/IDR) — Interactive Delphi Reconstructor（Delphi 反编译器，BCB/VCL GUI） |
| **原作者** | crypto（版权 2006–2018，MIT License，见仓库根 [`LICENSE`](../../../LICENSE)） |
| **本仓库** | [2003magic/idr-cli](https://github.com/2003magic/idr-cli) — 在上游 IDR 算法与知识库基础上移植的 **VCL-free CLI**，供 AI Agent / 自动化脚本调用 |
| **样本来源** | `bin/Idr.exe`、`syskb*.bin` 与上游 IDR 项目同源，可公开分发 |

测试用的 `Idr.exe` 是 **IDR 程序自身的 Delphi 7 PE**（用原版源码编译），不是第三方商业软件，适合作为公开回归样本。

## 主测试 EXE

| 文件 | 路径 | 说明 |
|------|------|------|
| **Idr.exe** | `bin/Idr.exe` | IDR 自身 Delphi 7 GUI 版 PE；含 17 个 DFM 窗体、完整 RTTI/VMT |
| **dis.dll** | 可选 | 仅 `-DIDR_DISASM_BACKEND=win32` 时需要；默认 Zydis 后端**不依赖** |

> 公开发布仓库仅跟踪 `bin/Idr.exe`；`bin/.gitignore` 忽略其它未列入版本库的文件。

## 知识库（KB）

| 文件 | 用途 |
|------|------|
| `syskb2.bin` … `syskb7.bin` | Delphi 2–7 单元匹配（**测试主要用 syskb7**） |
| `syskb2005.bin` … `syskb2014.bin` | 更高版本 Delphi（PE 检测 / 扩展测试） |

测试通过 `--kb-dir` 或 `IDR_REPO_ROOT` 指向**仓库根目录**加载 KB。

## 子目录

| 目录 | 任务 | 内容 |
|------|------|------|
| [`decompile/`](decompile/README.md) | T-073 | 固定 proc 地址的反编译 golden 文本（`manifest.txt` + `*.txt`） |
| [`export_lst/`](export_lst/manifest.txt) | T-100 / 10b-3 | Win32 LST 片段 golden（`004016C0.txt`）；Zydis `export_lst` 回归 |

## 测试如何引用

CMake 测试定义 `IDR_REPO_ROOT=${CMAKE_SOURCE_DIR}/..`（即仓库根）。典型用法：

```cpp
const std::string exe = repoRoot() + "/bin/Idr.exe";
const std::string kb  = repoRoot();  // syskb7.bin 在根目录
```

CLI 端到端示例（Agent 可照此调用）：

```bash
idr-cli analyze bin/Idr.exe --version 7 --kb-dir .
idr-cli export  bin/Idr.exe --format lst --out ./out --kb-dir .
```

## 获取 / 更新样本

1. **Idr.exe**：从 [crypto2011/IDR](https://github.com/crypto2011/IDR) 获取原版源码，用 C++Builder 6 编译 `Idr.bpr`（Release、Optimization Off），输出到 `bin/`；或使用本仓库已附带的 `bin/Idr.exe`。
2. **syskb\*.bin**：本仓库已附带；更多版本见上游 IDR 知识库包（`kb*.7z` / `syskb*.bin`）。
3. **decompile golden**： intentional 变更后运行 `idr_decompile_fixture_gen` 重新生成（见 `decompile/README.md`）。

## 合法性与许可

- 分析引擎与知识库逻辑源自 [crypto2011/IDR](https://github.com/crypto2011/IDR)，MIT License。
- `Idr.exe` 为本项目自编译产物（或上游同源二进制），与源码同许可。
- `syskb*.bin` 为 IDR 项目分发的符号知识库，随仓库提供。
- 勿将未知来源的恶意 EXE 提交进仓库；新增 fixture 须在 PR 中说明来源与用途。
