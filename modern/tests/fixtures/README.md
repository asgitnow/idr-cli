# Test fixtures（modern / CTest）

本目录及仓库根目录下的二进制文件为 **IDR modern** 集成测试所用样本。均可公开分发（与 IDR 开源仓库同源）。

## 主测试 EXE

| 文件 | 路径 | 说明 |
|------|------|------|
| **Idr.exe** | `bin/Idr.exe` | IDR 自身 Delphi 7 GUI 版（BCB 编译）；Delphi 7 PE，含 17 个 DFM 窗体、完整 RTTI/VMT |
| **dis.dll** | `bin/dis.dll` | x86 反汇编引擎（Windows 集成测试 / Win32 构建） |
| **Icons.dll** | `bin/Icons.dll` | 旧 GUI 图标；CLI 测试不依赖 |

> `bin/.gitignore` 忽略未跟踪文件，但 **Idr.exe / dis.dll 已纳入版本库** 供 CI 使用。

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

CMake 测试定义 `IDR_REPO_ROOT=${CMAKE_SOURCE_DIR}/..`（即 IDR 仓库根）。典型用法：

```cpp
const std::string exe = repoRoot() + "/bin/Idr.exe";
const std::string kb  = repoRoot();  // syskb7.bin 在根目录
```

CLI 端到端示例：

```bash
idr-cli analyze bin/Idr.exe --version 7 --kb-dir .
idr-cli export  bin/Idr.exe --format lst --out ./out --kb-dir .
```

## 获取 / 更新样本

1. **Idr.exe**：用 C++Builder / BCB6 编译 `Idr.bpr`（Release、Optimization Off），输出到 `bin/`。见 [`BUILD.md`](../../../BUILD.md)。
2. **syskb\*.bin**：仓库已附带；更多版本见 IDR 官方知识库包（`kb*.7z` / `syskb*.bin`）。
3. **decompile golden**： intentional 变更后运行 `idr_decompile_fixture_gen` 重新生成（见 `decompile/README.md`）。

## 合法性与许可

- `Idr.exe` 为本项目自编译产物，与源码同许可。
- `syskb*.bin` 为 IDR 项目分发的符号知识库，随仓库提供。
- 勿将未知来源的恶意 EXE 提交进仓库；新增 fixture 须在 PR 中说明来源与用途。
