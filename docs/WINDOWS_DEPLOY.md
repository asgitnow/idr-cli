# Windows 部署 idr-cli

> 脚本：`build-idr-cli-windows.ps1` · `deploy-idr-cli-local.ps1`

## 在 Windows 上构建（推荐）

在已克隆仓库的机器上，**PowerShell**：

```powershell
cd D:\path\to\idr-cli
Set-ExecutionPolicy Bypass -Scope Process -Force

# 若尚未安装构建工具：
winget install Kitware.CMake --accept-package-agreements
winget install Microsoft.VisualStudio.2022.BuildTools --override "--wait --quiet --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"

# 一键构建 + 复制到目标目录（默认 C:\IDR）
.\scripts\deploy-idr-cli-local.ps1
```

仅构建、不安装：

```powershell
.\scripts\build-idr-cli-windows.ps1 -Arch Win32
# 产物: modern\build\Release\idr-cli.exe
```

## 验证

```bat
idr-cli.exe --version
idr-cli.exe info Idr.exe --quick --kb-dir C:\IDR
idr-cli.exe analyze Idr.exe --version 7 --kb-dir C:\IDR
idr-cli.exe export Idr.exe --format idp --out C:\IDR\out --kb-dir C:\IDR --version 7
idr-cli.exe export C:\IDR\out\Idr.idp --format lst --out C:\IDR\out --kb-dir C:\IDR
idr-cli.exe info C:\IDR\out\Idr.idp --kb-dir C:\IDR
```

将 `Idr.exe` 与 `syskb*.bin` 放在 `--kb-dir` 指定目录（或仓库根目录）。

## 故障排除

| 现象 | 处理 |
|------|------|
| `Cannot Initialize Disasm` | 仅 `win32` backend 需要 `dis.dll`；默认 Zydis 无需 DLL |
| winget 下载失败 | 检查网络/代理后重试 |
| ctest 很慢 | 日常开发用 `build-idr-cli-windows.ps1`；全量测试见 `ci-modern.ps1` |

## CI

GitHub Actions `modern-ci.yml`（Win32 + Zydis + ctest）用于 PR 验证。
