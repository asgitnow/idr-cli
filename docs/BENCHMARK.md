# IDR 性能基准（T-094）

> 对比 **modern `idr-cli`** 与旧版 **`Idr.exe --cli`** 分析同一 PE 的耗时。  
> 环境差异较大时仅作参考；请在目标部署机上复测。

## 测试样本

| 项 | 值 |
|----|-----|
| 文件 | `bin/Idr.exe` |
| Delphi 版本 | 7（`--version 7`） |
| 流水线 | 19 步全分析（`analyze` 默认） |
| KB | 仓库根目录 `syskb7.bin` |

## modern `idr-cli`（macOS AppleClang, Release）

| 指标 | 值 |
|------|-----|
| 日期 | 2026-06-18 |
| 主机 | macOS（Apple Silicon，沙箱开发机） |
| 命令 | `idr-cli analyze bin/Idr.exe --version 7 --kb-dir .` |
| **real** | **~14.7 s** |
| user | ~14.5 s |
| procStart（完成后） | 6415 |
| VMT（命名） | 605 |

构建目录：`modern/build`，Release，`ctest` 29/29 通过。

## 旧版 `Idr.exe --cli`（Windows）

| 指标 | 值 |
|------|-----|
| 状态 | ⬜ 待测（需 Windows + 重编译含 `--cli` 的 Idr.exe） |
| 建议命令 | `Idr.exe --cli C:\IDR\bin\Idr.exe --version 7 --info` 或全分析等价路径 |

在 LAN Windows 主机上可复测：

```bat
powershell -Command "Measure-Command { Idr.exe --cli C:\IDR\Idr.exe --version 7 2>$null | Out-Null }"
```

## 复现 modern 计时

```bash
./scripts/ci-modern.sh
cd modern/build
/usr/bin/time -p ./idr-cli analyze ../../bin/Idr.exe --kb-dir ../../ --version 7 >/dev/null
```

Windows（Win32 构建 + `dis.dll` 在 PATH）：

```powershell
.\scripts\ci-modern.ps1
Measure-Command { .\modern\build\Release\idr-cli.exe analyze bin\Idr.exe --version 7 --kb-dir . 2>$null | Out-Null }
```

## 说明

- macOS 上 **不加载 `dis.dll`**，反汇编步为 stub；Windows Win32 构建更接近生产性能。
- `decompile_fixture` 测试单独约 **100 s**（含一次全分析 + 3 个 proc golden），不计入上表 analyze 计时。
- 后续可在 CI nightly 或发布前更新本表一行。
