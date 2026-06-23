# dis.dll 替换评估（T-100 预备）

> **状态**：✅ **T-100 完成**（10b-4：全平台默认 Zydis；发布包默认无 `dis.dll`）。
> 现有契约见 [`DIS_DLL.md`](DIS_DLL.md)。

## 动机

- `dis.dll` 无源码，仅 **Win32 x86** 可加载
- Linux/macOS CI 上 `Disassemble()` 为 stub，LST/反编译质量受限
- 发布包必须捆绑私有 DLL

## 候选库

| 库 | 许可 | 32-bit x86 | 备注 |
|----|------|------------|------|
| **Zydis** | MIT | ✅ | 活跃维护，API 清晰，适合填 `DisInfo` |
| **distorm** | BSD | ✅ | 轻量，仅格式字符串，需自行解析操作数 |

**推荐**：Zydis（解码 + Intel 语法 + 可扩展 operand API）。

## 集成难点（非 trivial）

1. **`DisInfo` 语义**  
   除 mnem 外，analyze/decompile 依赖 `OpType[]`、`Call`/`Branch`/`Ret`、`BaseReg` 等；需在 Zydis 回调中映射。

2. **`disasm_dis_layout.h`**  
   当前通过 **DIS 对象内存偏移** 读 Borland 内部状态（`computeAddressWithDisp` 等）。T-100 须 **删除或隔离** 这些路径，改为纯 `DisInfo` 字段。

3. **`GetOp` / `MatchCode`**  
   KB 字节码匹配假设与 legacy dis 输出一致；替换后需跑全量 `ctest -R analyze` + `export_lst` golden diff。

4. **Win32 回归**  
   过渡期保留 `disasm_win32.cpp` backend，CMake 选项 `IDR_DISASM_BACKEND=win32|zydis`；**默认 zydis**（10b-4 ✅）。

## 建议实施步骤（T-100 子批次）

| 批次 | 内容 | 验收 |
|------|------|------|
| **10b-1** ✅ | CMake `find_package(Zydis)` / FetchContent + `disasm_zydis.cpp` 最小 `Disassemble` | `disasm_test` 5 指令在非 Win 通过 |
| **10b-2** ✅ | 填 `DisInfo` 操作数（`OpRegIdx` +16、分支 `Immediate`） | `analyze_test` + `decompile_fixture` 29/29 |
| **10b-3** ✅ | 移除 analyze 对 `disasm_dis_layout.h` 路径依赖；LST legacy 格式 | `export_lst` golden + Win32 diff 可接受 |
| **10b-4** ✅ | 默认 zydis，win32 可选 | 打包无 `dis.dll`；`ctest` 29/29 |

## 不在 T-100 范围

- Delphi 反编译语义重写（Phase 7 已完成部分）
- GUI `Idr.exe` 改用 Zydis（T-102 双轨后再议）

## 参考

- [`docs/LINUX_PORT.md`](LINUX_PORT.md) — 跨平台结论
- [`modern/src/disasm/disasm_win32.cpp`](../modern/src/disasm/disasm_win32.cpp)
