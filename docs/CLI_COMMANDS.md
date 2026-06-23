# IDR CLI 指令表

> **用途**：**AI Agent 与自动化脚本**调用 idr-cli 的权威参考。  
> **调用约定**：Agent 执行 shell 命令前查本表；对用户说「用 CLI 分析 xxx.exe」时，优先使用 **Modern `idr-cli`** 一节。

**设计原则**（面向 Agent）：

| 流 | 内容 | Agent 用法 |
|----|------|------------|
| **stdout** | 成功时 JSON（`analyze` / `info`）或静默（`export`） | 解析 JSON 字段：`status`, `delphi_version`, `units`, `classes`, `forms` 等 |
| **stderr** | `INFO:` 进度 · `ERROR:` 失败 | 日志与错误诊断，勿与 JSON 混读 |
| **退出码** | `0` 成功 · 非零失败 | 脚本/Agent 分支判断 |

**状态标记**：✅ 可用 · 🔄 开发中 · ⬜ 计划中 · 🗄 仅旧版（需 C++Builder 编译）

---

## 快速索引

| 二进制 | 平台 | 构建方式 | 状态 |
|--------|------|----------|------|
| `Idr.exe --cli` | Windows | C++Builder / BCB6 | 🗄 源码已有，需重编译 |
| `idr-cli.exe` | Windows/macOS/Linux | `cmake --build modern/build` | ✅ `analyze`/`info`/`export lst,idc,pas,idp`；支持 `.idp` 输入 |

---

## 一、当前可用指令（Legacy：`Idr.exe --cli`）

> 来源：`IdrCli.cpp`（VCL 版 CLI 补丁）。**需用 C++Builder 重新编译 `Idr.bpr` 后才生效。**  
> 仓库内 `bin/Idr.exe` 为旧 GUI 版，**不含** `--cli`。

### 1.1 主命令

```bat
Idr.exe --cli <file> [options]
```

| 参数 | 说明 | 示例 |
|------|------|------|
| `<file>` | 目标 EXE / DLL / IDR 项目 (.idp) | `app.exe` |
| `--version N` | Delphi 版本（0=自动，2–7、2005–2014） | `--version 7` |
| `--kb PATH` | 自定义知识库 .bin | `--kb C:\IDR\syskb7.bin` |
| `--out DIR` | 导出输出目录 | `--out D:\output` |
| `--export FMT` | 导出格式（逗号分隔） | `--export lst,idc` |
| `--modern` | 使用 `idr_modern.dll`（analyze + `--export lst,idc,pas`） | `--modern --export lst` |
| `--help` | 显示帮助 | `--help` |

**GUI（重编译后）**：**Tools → Modern Engine** — Analyze / Export LST·IDC·PAS·All（需 `idr_modern.dll` 与已加载 PE）

### 1.2 `--export` 格式值

| 值 | 输出 | 说明 |
|----|------|------|
| `lst` | `.lst` | 反汇编/符号列表 |
| `idc` | `.idc` | IDA Pro 脚本 |
| `pas` | `.pas` + `.dfm` | Delphi 项目骨架 |
| `idp` | `.idp` | IDR 项目文件 |
| `all` | 以上全部 | |

### 1.3 输出约定

| 流 | 内容 |
|----|------|
| **stdout** | 成功时 JSON 摘要（`status`, `file`, `delphi_version`, `units`, `classes`, `forms`） |
| **stderr** | 进度 `INFO:` / 错误 `ERROR:` |

### 1.4 常用示例

```bat
REM 分析 EXE，输出 JSON 摘要
Idr.exe --cli C:\target\app.exe

REM 指定 Delphi7，导出 lst + idc
Idr.exe --cli app.exe --version 7 --export lst,idc --out D:\output

REM 从 IDR 项目导出 Delphi 源码
Idr.exe --cli project.idp --export pas --out D:\src

REM 全量导出
Idr.exe --cli app.exe --export all --out D:\output
```

### 1.5 依赖文件（与 Idr.exe 同目录）

```
Idr.exe
dis.dll
Icons.dll
syskb{N}.bin    # N = Delphi 版本号
```

### 1.6 PowerShell 封装

```powershell
.\scripts\idr-cli.ps1 -File app.exe -Version 7 -Export lst,idc -Out D:\output
```

---

## 二、Modern 指令（目标：`idr-cli.exe`）

> 由 `modern/` 迁移逐步交付。完成对应迁移任务后，在 **第三节** 登记并标 ✅。

### 2.1 命令结构（T-080 已交付）

```bat
idr-cli [global-options] <command> [command-options]
```

| 子命令 | 说明 | 状态 |
|--------|------|------|
| `analyze` | 加载并运行 19 步分析流水线；stdout JSON 摘要 | ✅ T-080 + T-084 |
| `info` | 打印 JSON 摘要（`--quick` 仅 PE 元数据） | ✅ T-080 |
| `export` | 导出 lst/idc/pas/idp | ✅ lst+idc+pas+idp（T-081/082/083/103） |
| `help` | 帮助（`help analyze` 等） | ✅ T-080 |
| `--version` | 打印版本号 | ✅ T-004 |

**全局选项**：`--verbose` / `--log-file PATH`

| 命令 | 常用选项 |
|------|----------|
| `analyze <file>` | `--version N` `--kb PATH` `--kb-dir DIR` `--steps 1-19` |
| `info <file>` | `--quick` `--version N` `--kb-dir DIR` |
| `export <file>` | `--format lst,idc,pas,idp` `--out DIR` `--version N` `--kb-dir DIR` |

### 2.2 当前可用示例

```bat
REM T-004 / T-080
idr-cli --version
idr-cli --help
idr-cli help analyze
idr-cli --verbose analyze app.exe --version 7 --kb-dir C:\IDR

REM T-080 info（JSON 到 stdout，进度到 stderr）
idr-cli export app.exe --format lst --out ./out --kb-dir C:\IDR
idr-cli export app.exe --format idc --out ./out --version 7 --kb-dir C:\IDR
idr-cli export app.exe --format pas --out ./src --version 7 --kb-dir C:\IDR
idr-cli export app.exe --format idp --out ./out --version 7 --kb-dir C:\IDR
idr-cli export project.idp --format lst --out ./out --kb-dir C:\IDR
idr-cli info project.idp --quick
idr-cli info app.exe --version 7 --kb-dir C:\IDR
idr-cli analyze app.exe --version 7 --kb-dir C:\IDR

REM 全局日志
idr-cli --log-file idr.log --verbose analyze app.exe --kb-dir C:\IDR
```

### 2.3 说明

- **`.idp` 输入**：用 `export` / `info` 加载已分析项目（跳过重分析）；`analyze` 子命令暂不支持 `.idp`。
- **知识库**：`--kb-dir` 指向含 `syskb{N}.bin` 的目录（如仓库根或 `C:\IDR`）；也可用 `--kb PATH` 指定单个 `.bin`。
- **反汇编**：默认 Zydis，无需 `dis.dll`；Windows 可选 `-DIDR_DISASM_BACKEND=win32` + `dis.dll`。

---

## 三、迁移任务 → CLI 指令登记簿

> **规则**：每完成一个迁移任务，在本表追加一行；若该任务不引入新 CLI 能力，写「—（无新指令）」。

| 任务 | 日期 | 新增/变更指令 | 状态 | 验证命令 |
|------|------|---------------|------|----------|
| — | 2026-06-15 | 建立本指令表；登记 Legacy `Idr.exe --cli` 全套参数 | 🗄 | `Idr.exe --cli --help`（需重编译） |
| T-001 | 2026-06-15 | —（脚手架，无 CLI） | ✅ | `cmake -S modern -B modern/build` |
| T-002 | 2026-06-15 | —（无新指令） | ✅ | `cmake -S modern -B modern/build`（输出含 `C++17`） |
| T-003 | 2026-06-15 | —（无新指令） | ✅ | 按 `modern/README.md` 执行 `cmake -S modern -B modern/build` |
| T-004 | 2026-06-15 | `idr-cli.exe --version`、`--help` | ✅ | `modern/build/idr-cli --version` |
| T-005 | 2026-06-15 | —（CTest 占位 `smoke`） | ✅ | `cd modern/build && ctest --output-on-failure` |
| T-010 | 2026-06-15 | —（无新指令） | ✅ | `ctest -R types_compile` |
| T-011 | 2026-06-15 | —（无新指令） | ✅ | `ctest -R platform_compile` |
| T-012 | 2026-06-15 | —（无新指令） | ✅ | `ctest -R flags` |
| T-013 | 2026-06-15 | —（无新指令） | ✅ | `ctest -R address` |
| T-014 | 2026-06-15 | `idr-cli --verbose`、`--log-file PATH` | ✅ | `idr-cli --verbose 2>&1`（含 `DEBUG:`） |
| T-015 | 2026-06-15 | —（文档，无新指令） | ✅ | 阅读 `docs/VCL_DEPENDENCY_MAP.md` 五模块表 |
| T-020 | 2026-06-15 | —（头文件，无新 CLI） | ✅ | `ctest -R disasm_compile` |
| T-021 | 2026-06-16 | —（无新指令） | ✅ | `ctest -R disasm`（非 Win32 仅单元测试；Win32 需 `dis.dll`） |
| T-022 | 2026-06-16 | —（无新指令） | ✅ | `ctest -R disasm` |
| T-023 | 2026-06-16 | —（文档 `DIS_DLL.md`，无新 CLI） | ✅ | 阅读 `docs/DIS_DLL.md` |
| T-030 | 2026-06-16 | —（头文件 `idr/kb.h`，无新 CLI） | ✅ | `ctest -R kb_compile` |
| T-031 | 2026-06-16 | —（无新指令） | ✅ | `ctest -R kb`（Open syskb7） |
| T-032 | 2026-06-16 | —（无新指令） | ✅ | `ctest -R kb`（GetModuleName/GetProcInfo） |
| T-033 | 2026-06-16 | —（无新指令） | ✅ | `ctest -R kb`（MatchCode/ScanCode） |
| T-034 | 2026-06-16 | —（无新指令） | ✅ | `ctest -R kb`（syskb2+syskb7） |
| T-040 | 2026-06-16 | —（头文件 `idr/info.h`，无新 CLI） | ✅ | `ctest -R info_compile` |
| T-041 | 2026-06-16 | —（无新指令） | ✅ | `ctest -R info`（InfoStore API） |
| T-042 | 2026-06-16 | —（无新指令） | ✅ | `ctest -R info`（makePrototype ×3） |
| T-050 | 2026-06-16 | —（库 `idr/pe.h` + `idr_pe`，无新 CLI） | ✅ | `ctest -R pe_compile` |
| T-051 | 2026-06-16 | —（无新指令） | ✅ | `ctest -R pe`（Idr.exe 导入列表非空） |
| T-052 | 2026-06-16 | —（无新指令） | ✅ | `ctest -R pe`（Delphi7 RTTI 合成样本 → 7） |
| T-053 | 2026-06-16 | —（无新指令） | ✅ | `ctest -R pe`（Idr.exe loadUnits > 0） |
| T-054 | 2026-06-16 | —（无新指令） | ✅ | `ctest -R pe`（Idr.exe enumDfmResources 含 TFMAIN） |
| T-060 | 2026-06-16 | —（库 `idr_analyze` + `AnalyzeContext`，无 CLI） | ✅ | `ctest -R analyze_compile` |
| T-061 | 2026-06-16 | —（无新指令） | ✅ | `ctest -R analyze`（Step 1–5，cfPass0） |
| T-062 | 2026-06-16 | —（无新指令） | ✅ | `ctest -R analyze`（Step 6–10，VMT 扫描） |
| T-063 | 2026-06-16 | —（无新指令） | ✅ | `ctest -R analyze`（cfPass1） |
| T-064 | 2026-06-16 | —（无新指令） | ✅ | `ctest -R analyze`（cfPass2） |
| T-065 | 2026-06-16 | —（无新指令） | ✅ | `ctest -R analyze`（Step 1–19 完成） |
| T-066 | 2026-06-16 | —（`ProgressCallback`，库内 API，无 CLI） | ✅ | `ctest -R analyze`（progress_lines=5） |
| T-070 | 2026-06-17 | —（库 `idr_decompile` + `idr/decompile.h`，无 CLI） | ✅ | `ctest -R decompile` |
| T-071 | 2026-06-17 | —（库 API `DecompileSession::decompileProc`，无 CLI） | ✅ | `ctest -R decompile_proc` |
| T-072 | 2026-06-17 | —（BJL/if/loop 控制流，库内 `idr_decompile`，无 CLI） | ✅ | `ctest -R decompile` + `ctest` 19/19 |
| T-073 | 2026-06-17 | —（golden 回归 `decompile_fixture`，无 CLI） | ✅ | `ctest -R decompile_fixture`（~100s） |
| T-080 | 2026-06-17 | `idr-cli analyze` / `info` / `export`(stub) / `help`；全局 `--verbose` `--log-file` | ✅ | `ctest -R cli_`；`idr-cli analyze Idr.exe --steps 1-5` |
| T-081 | 2026-06-17 | `idr-cli export --format lst` | ✅ | `ctest -R export_`；`idr-cli export Idr.exe --format lst` |
| T-082 | 2026-06-17 | `idr-cli export --format idc` | ✅ | `ctest -R export_idc`；`idr-cli export Idr.exe --format idc` |
| T-083 | 2026-06-18 | `idr-cli export --format pas` | ✅ | `ctest -R export_pas` |
| T-084 | 2026-06-18 | `idr-cli analyze` stdout JSON 摘要 | ✅ | `ctest cli_analyze_json` |
| T-085 | 2026-06-18 | `idr-cli export --format lst --out DIR` 端到端 | ✅ | `ctest cli_export_e2e` |
| T-090 | 2026-06-18 | —（fixtures 文档 `tests/fixtures/README.md`） | ✅ | 阅读该 README |
| T-091 | 2026-06-18 | —（CI：`.github/workflows/modern-ci.yml`、`scripts/ci-modern.sh`） | ✅ | `./scripts/ci-modern.sh` |
| T-092 | 2026-06-18 | —（打包 `scripts/package-idr-cli.sh` → `dist/*.zip`） | ✅ | `./scripts/package-idr-cli.sh` |
| T-093 | 2026-06-18 | —（根 `README.md` modern 章节） | ✅ | 阅读根 README |
| T-094 | 2026-06-18 | —（`docs/BENCHMARK.md` 性能记录） | ✅ | 阅读 `docs/BENCHMARK.md` |
| T-101 | 2026-06-18 | —（`docs/LINUX_PORT.md`；CI ubuntu job） | ✅ | 阅读 `docs/LINUX_PORT.md` |
| T-100 | 2026-06-22 | —（Zydis 后端 `-DIDR_DISASM_BACKEND=zydis`，无新 CLI） | ✅ | `ctest -R disasm` |
| T-100 | 2026-06-22 | —（Zydis `DisInfo` 操作数 + decompile golden，无新 CLI） | ✅ | `ctest` 29/29 |
| T-102 | 2026-06-22 | `Idr.exe --cli … --modern [--export lst,idc,pas,idp]`；GUI **Tools→Modern Engine** | ✅ | `ctest -R bridge`；`docs/GUI_MODERN_BRIDGE.md` |
| T-103 | 2026-06-22 | `idr-cli export --format idp`；`--modern --export idp` | ✅ | `ctest -R export_idp` |
| T-104 | 2026-06-22 | `idr-cli export/info <file.idp>`（读 IDP，跳过重分析） | ✅ | `ctest -R export_idp` 往返 |
| T-105 | 2026-06-22 | —（`SegmentInfo`→`idr::DWord` 修复 MSVC `idp_reader`；Windows 部署验收） | ✅ | `./scripts/deploy-idr-cli-remote.sh`；远程 `export --format idp` |
| T-106 | 2026-06-22 | —（IDP `types_num` 从 RTTI/VMT 自动填充；`collectIdpTypes` API） | ✅ | `ctest -R export_idp`（types≥50 往返） |
| T-107 | 2026-06-22 | —（IDP ClassTree VMT 继承树 + `countIdpClassTreeNodes`；`readIdp` 单根树修复） | ✅ | `ctest -R export_idp`（class_nodes≥50） |

---

## 四、按场景选用

> **推荐**：日常一律用 **`idr-cli`**（modern）。Legacy `Idr.exe --cli` 仅作对照或需旧 GUI 时用。

| 你想做的事 | 命令（`idr-cli`） |
|------------|-------------------|
| 分析 Delphi EXE（19 步 + JSON 摘要） | `idr-cli analyze app.exe --version 7 --kb-dir C:\IDR` |
| 只要 JSON 摘要（全分析） | `idr-cli info app.exe --version 7 --kb-dir C:\IDR` |
| 只要 PE 元数据（跳过全分析） | `idr-cli info app.exe --quick --kb-dir C:\IDR` |
| 从 IDR 项目读摘要 / 导出 | `idr-cli info project.idp` · `idr-cli export project.idp --format lst --out ./out --kb-dir C:\IDR` |
| 导出反汇编列表 `.lst` | `idr-cli export app.exe --format lst --out ./out --kb-dir C:\IDR` |
| 导出 IDA 脚本 `.idc` | `idr-cli export app.exe --format idc --out ./out --version 7 --kb-dir C:\IDR` |
| 导出 Delphi 工程 `.pas` + `.dfm` | `idr-cli export app.exe --format pas --out ./src --version 7 --kb-dir C:\IDR` |
| 保存 IDR 项目 `.idp` | `idr-cli export app.exe --format idp --out ./out --version 7 --kb-dir C:\IDR` |
| 一次导出多种格式 | `idr-cli export app.exe --format lst,idc,pas,idp --out ./out --version 7 --kb-dir C:\IDR` |
| 远程 SSH（Windows 主机） | `ssh host "C:\\IDR\\idr-cli.exe analyze C:\\target\\app.exe --version 7 --kb-dir C:\\IDR"` |
| 查版本 / 帮助 | `idr-cli --version` · `idr-cli --help` · `idr-cli help export` |
| macOS 本地构建与运行 | `cmake -S modern -B modern/build && cmake --build modern/build` → `modern/build/idr-cli analyze …` |

**打包部署**（含 `syskb*.bin`）：`./scripts/package-idr-cli.sh` → `dist/idr-cli-*.zip`；Windows 内网：`./scripts/deploy-idr-cli-remote.sh` → `C:\IDR\idr-cli.exe`。

**仍用 Legacy 时**：`Idr.exe --cli app.exe …`（需 C++Builder 重编译；远程 SSH 上易挂起，不推荐）。

---

## 五、变更日志

| 日期 | 变更 |
|------|------|
| 2026-06-15 | 初版：Legacy CLI 全表 + Modern 计划 + 任务登记簿 |
| 2026-06-15 | T-001 登记：无新 CLI，cmake configure 验证 |
| 2026-06-15 | T-002 登记：CompilerWarnings.cmake，无新 CLI |
| 2026-06-15 | T-003 登记：modern/README.md，无新 CLI |
| 2026-06-15 | T-004 登记：`idr-cli --version` / `--help` |
| 2026-06-15 | T-005 登记：CTest smoke 占位，无新 CLI |
| 2026-06-15 | T-010 登记：types.h 提取，无新 CLI |
| 2026-06-15 | T-011 登记：platform.h 类型别名，无新 CLI |
| 2026-06-15 | T-012 登记：flags.h Set/Clear/Test，无新 CLI |
| 2026-06-15 | T-013 登记：address.h Adr2Pos/Val2Str*，无新 CLI |
| 2026-06-16 | T-021/T-022 登记：idr_disasm 库与 `ctest -R disasm` |
| 2026-06-16 | T-023 登记：DIS_DLL.md；Phase 2 全部完成 |
| 2026-06-16 | T-030~034 登记：idr_kb 库与 `ctest -R kb`；Phase 3 全部完成 |
| 2026-06-16 | T-040~042 登记：idr_info 库与 `ctest -R info`；Phase 4 全部完成 |
| 2026-06-16 | T-050~054 登记：idr_pe 库与 `ctest -R pe`；Phase 5 全部完成 |
| 2026-06-16 | T-060/T-061/T-066 登记：idr_analyze 库与 `ctest -R analyze`；Phase 6 部分完成 |
| 2026-06-16 | T-062~065 登记：全 19 步分析流水线；Phase 6 全部完成 |
| 2026-06-17 | T-070 / 批次 7a：`idr_decompile` 库与 `ctest -R decompile`；无新 CLI |
| 2026-06-17 | T-071 / 批次 7b：`DecompileSession::decompileProc` 与 `ctest -R decompile_proc`；无新 CLI |
| 2026-06-17 | T-072 / 批次 7c：BJL + AnalyzeConditions + loop；`ctest` 19/19；无新 CLI |
| 2026-06-17 | T-081 / 批次 8b：`idr_export` + `export --format lst`；`ctest -R export_` |
| 2026-06-17 | T-080 / 批次 8a：`idr-cli analyze`/`info`/`help`；`ctest -R cli_` 3 项 |
| 2026-06-17 | T-082 / 批次 8c：`export --format idc`；`ctest -R export_idc` |
| 2026-06-18 | T-083：`export --format pas`；`ctest -R export_pas` |
| 2026-06-18 | T-084：`analyze` stdout JSON；`ctest cli_analyze_json` |
| 2026-06-18 | T-085：端到端 export lst；`ctest cli_export_e2e`；Phase 8 完成 |
| 2026-06-18 | T-090~094：fixtures/CI/打包/README/BENCHMARK；Phase 9 完成；无新 CLI |
| 2026-06-18 | T-101：`docs/LINUX_PORT.md` + CI ubuntu；无新 CLI |
| 2026-06-22 | T-100 / 10b-1：Zydis 反汇编后端；`-DIDR_DISASM_BACKEND=zydis`；`ctest -R disasm`；无新 CLI |
| 2026-06-22 | T-100 / 10b-2：Zydis `DisInfo` 操作数 + decompile golden 重生成；`ctest` 29/29；无新 CLI |
| 2026-06-22 | T-104 / 10d-2：`idp_reader` + `export/info` 支持 `.idp` 输入 |
| 2026-06-22 | T-103 / 10d-1：`export --format idp`；`idp_writer` + `ctest export_idp` |
| 2026-06-22 | T-107 / 11c：IDP ClassTree 序列化 + readIdp 修复；—（无新 CLI） |
| 2026-06-22 | **第四节** 按场景选用：全部切换为 `idr-cli` 推荐用法（迁移完成） |
| 2026-06-22 | T-102 / 10c-2：`idr_bridge_run` export + `--modern --export`；`ctest bridge` LST E2E |
| 2026-06-15 | T-015 登记：VCL_DEPENDENCY_MAP.md，无新 CLI |
| 2026-06-15 | T-020 登记：disasm.h 接口，无新 CLI |
| 2026-06-16 | T-021/T-022 登记：disasm 库与测试，无新 CLI |

---

## 六、维护说明（给 AI）

完成迁移任务后，除更新 `MIGRATION_PLAN.md` 外，**必须**更新本节登记簿：

1. 在 **第三节** 找到对应任务行，填写：日期、新增指令、状态 ✅、验证命令
2. 若引入用户可调用的新命令，同步更新 **第二节** 示例
3. 在 **第五节** 变更日志追加一行
4. 状态：✅ 已验证可用 · 🔄 已实现未验证 · ⬜ 计划中
