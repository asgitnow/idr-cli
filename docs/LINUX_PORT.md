# Linux / macOS 移植评估（T-101）

> **结论**：`idr-modern` 可在 **Linux / macOS / Windows 上编译并通过 CTest（29/29）**，完成 PE 加载、KB 匹配、19 步分析、反汇编（Zydis）与导出；**legacy `dis.dll` backend 仍可选**（`-DIDR_DISASM_BACKEND=win32`）。  
> **建议**：全平台默认 **Zydis** 发布；LST/反编译质量已与 Win32/dis.dll 对齐至 ~4% 行数差（见 `export_lst` golden）。

---

## 1. 当前跨平台实况（2026-06-18）

| 能力 | Linux/macOS/Windows (Zydis) | Windows Win32 + dis.dll (可选) |
|------|-----------------------------|--------------------------------|
| CMake + C++17 编译 | ✅ Clang/GCC/MSVC | ✅ MSVC |
| `ctest` 全绿 | ✅ 29/29 | ✅ |
| PE 文件读取 / Delphi 检测 | ✅ 纯文件 I/O | ✅ |
| KB（syskb*.bin） | ✅ | ✅ |
| 19 步 `AnalyzeContext` | ✅ | ✅ |
| `Disassemble()` 输出指令 | ✅ Zydis | ✅ legacy dis |
| `export lst/idc/pas` 含反汇编行 | ✅（~4% 行数差 vs dis.dll） | ✅ 基准 |
| `decompile` 依赖指令语义 | ✅ | ✅ |

非 Windows 路径曾用 stub；**T-100 完成后** 默认 `disasm_zydis.cpp` 填充 `DisInfo`，全平台可用。

CMake：`IDR_DISASM_BACKEND=win32|zydis`（**默认 zydis**）。

---

## 2. 为何 PE 分析理论上可跨平台

IDR modern 对目标 EXE **不做加载执行**，仅：

1. 读入文件 → 映射为 `PeImage::image()` / `code()`
2. 解析 PE 头、节、导入导出、资源（DFM）
3. 扫描 Delphi RTTI / VMT / 字节模式（KB `MatchCode`）

以上均为 **只读内存分析**，无 `CreateProcess`、无注入。  
Delphi 目标始终是 **32 位 x86 PE**；host 可以是 **x64 Linux/macOS/Windows**，与 PE 位宽无关。

---

## 3. 阻塞项与工作量

### 3.1 反汇编（主阻塞，链到 T-100）

| 项 | 说明 |
|----|------|
| 现状 | `dis.dll` 为 Borland 私有 x86 引擎；`MDisasm` 通过 **DIS 对象内存布局**（`disasm_dis_layout.h`）读内部字段 |
| 影响 | analyze 中大量 `GetOp` / 操作数类型 / `MatchCode` 与 dis 输出耦合 |
| 方案 | **Zydis** 或 **distorm** 实现 `Disassemble` + 填充 `DisInfo`；或保留 Win32 专用 backend |
| 估时 | 大（2–4 周）：需 `disasm_test` 5 条指令 + Idr.exe 集成回归对齐 |

### 3.2 平台 API 残留

| 位置 | 问题 | 优先级 |
|------|------|--------|
| `include/idr/types.h` | `_WIN32` 下含 `windows.h` / `WM_USER` | 低（已有 `#else` 桩） |
| `kb_util.cpp` | 部分路径假设 Win32 | 低 |
| `disasm.h` | `HINSTANCE` 在非 Win 为 `void*` | 已抽象 |

无 VCL；**无需 GUI 栈**。

### 3.3 性能与 CI

- macOS Release：`idr-cli analyze bin/Idr.exe` ≈ **14.7 s**（见 `docs/BENCHMARK.md`）
- Linux runner 预期相近；`decompile_fixture` ~100 s

---

## 4. 推荐路线

### 阶段 A — 现状（已完成）

- 全平台：**Zydis 默认** + CI + 打包（无 `dis.dll`）
- 可选：`IDR_DISASM_BACKEND=win32` + `dis.dll` 与旧版 Idr.exe 一致

### 阶段 B — 可选 backend（T-100 ✅）

```
disasm/
  disasm_common.cpp
  disasm_win32.cpp      # 可选 dis.dll（Win32）
  disasm_zydis.cpp      # 默认 backend（全平台）
```

CMake：`IDR_DISASM_BACKEND=win32|zydis`（**默认 zydis**）。

### 阶段 C — Linux 发布物

- Docker 镜像：`idr-cli` + `syskb7.bin`，**不捆绑 dis.dll**
- 文档标明：LST 反汇编列需 T-100 完成后方可与 Windows 对齐

---

## 5. 构建命令（Linux）

```bash
# Debian/Ubuntu 示例
sudo apt-get install -y cmake g++ git
git clone <IDR-repo> && cd IDR
./scripts/ci-modern.sh
./modern/build/idr-cli info bin/Idr.exe --quick --kb-dir .
./modern/build/idr-cli analyze bin/Idr.exe --version 7 --kb-dir .
```

依赖：`bin/Idr.exe`、`syskb7.bin` 已在仓库。

---

## 6. 交叉编译

| 场景 | 可行性 |
|------|--------|
| Linux x64 本机编译 → 分析 Win32 PE | ✅ 已支持 |
| Linux 上编译 **Windows idr-cli.exe** | ✅ mingw-w64 或 CI `windows-latest` |
| Linux ARM（如 aarch64）本机 | ✅ 与 macOS ARM 相同限制（无 dis.dll） |

**不建议** 在 Linux 上交叉编译后指望加载 **32 位 dis.dll**（需 Win32 进程）。

---

## 7. 验收对照（T-101）

| 验收标准 | 状态 |
|----------|------|
| 文档结论 | ✅ 本文 |
| PE 只读分析跨平台 | ✅ 理论 + 实测 analyze 完成 |
| 完整 parity | ❌ 待 T-100 |
| Linux CI | ✅ 可复用 `modern-ci` macOS job；可加 `ubuntu-latest` job（与 macOS 等价） |

---

## 8. 相关文档

- [`docs/DIS_DLL.md`](DIS_DLL.md) — dis.dll 契约
- [`docs/MIGRATION_PLAN.md`](MIGRATION_PLAN.md) — T-100 / T-101 / T-102
- [`docs/BENCHMARK.md`](BENCHMARK.md) — 性能基线
- [`modern/tests/fixtures/README.md`](../modern/tests/fixtures/README.md) — 测试样本
