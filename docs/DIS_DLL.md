# dis.dll 接口契约

> **用途**：记录 IDR 反汇编引擎 `dis.dll` 的加载方式、导出符号与失败模式。  
> **modern 实现**：`modern/src/disasm/disasm_win32.cpp`（`idr::disasm::MDisasm`）  
> **关联任务**：T-021 ~ T-023

---

## 文件与平台

| 项 | 说明 |
|----|------|
| 文件名 | `dis.dll`（与 `Idr.exe` 同目录） |
| 架构 | **32 位 x86**（BCB6 / 旧版 IDR 配套） |
| 源码 | 无；仅二进制分发 |
| modern 支持 | `_WIN32` + **`_M_IX86`** 下完整反汇编；Win64 / macOS / Linux 编译通过但 `Init()` 返回 0 |

将 `dis.dll` 放在进程当前目录，或设置环境变量：

```bat
set IDR_DIS_DLL=C:\IDR\dis.dll
```

---

## 加载流程（`MDisasm::Init`）

1. `LoadLibraryA("dis.dll")` 或 `LoadLibraryA(IDR_DIS_DLL)`
2. `GetProcAddress` 解析三个 **Borland C++ 修饰名** 导出
3. 调用 `PdisNew(1)` 创建 `DIS` 实例（存入 `dis_`）
4. 任一步失败 → `Init()` 返回 `0`，`hModule` 释放

成功返回 `1`。

---

## 导出函数

| 修饰名 | 用途 | 调用约定 | modern 类型别名 |
|--------|------|----------|-----------------|
| `?PdisNew@DIS@@SGPAV1@W4DIST@1@@Z` | 工厂：创建 `DIS*` | `__stdcall` | `PdisNewFn` |
| `?CchFormatInstr@DIS@@QBEIPADI@Z` | 格式化指令文本（legacy 中部分路径已注释） | `__stdcall` | `CchFormatInstrFn` |
| `?Dist@DIS@@QBE?AW4DIST@1@XZ` | 返回 DIST 枚举 | `__stdcall` | `DistFn` |

`PdisNew` 参数 `1` 与旧版 `Disasm.cpp` 一致（x86 反汇编模式）。

---

## 反汇编调用（vtable）

`MDisasm::Disassemble(byte*, int64_t addr, ...)` 通过 **DIS 实例 vtable** 调用，而非直接导出：

| 项 | 值 |
|----|-----|
| vtable 偏移 | `+0x18`（第 6 个槽位） |
| 调用约定 | `__thiscall`（`ECX` = `this`） |
| 参数（从右到左压栈） | `addrLow`, `addrHigh`, `codePtr`, `maxLen=0x64` |

返回值：指令长度（字节）；`0` 表示无法解码。

modern 在 `disasm_dis_layout.h` 中定义 `kVtableDisassemble = 0x18`。

---

## DIS 对象内存布局（modern 读取偏移）

`disasm_win32.cpp` 用 C++ 指针读取替代旧版 inline asm。主要偏移（相对 `DIS*` 基址）：

| 偏移 | 字段含义 |
|------|----------|
| `0x08` | 地址模式标志 |
| `0x28` / `0x2C` | 地址计算辅助 |
| `0x38` | 当前指令长度 |
| `0x3C` | 指令字节缓冲 |
| `0x4C` | 格式化信息相对指针 |
| `0x50` | 地址大小（16/32 位） |
| `0x51` | 操作数大小 |
| `0x52` | 段前缀 |
| `0x53` | 重复前缀 |
| `0x58` | 操作码区相对指针 |
| `0x5C` | ModR/M 后字节区相对指针 |
| `0x64` | 立即数/位移数据区相对指针 |
| `0x68` | 跳转目标计算种类 |

完整常量见 `modern/src/disasm/disasm_dis_layout.h`。

---

## 失败模式

| 现象 | 原因 | modern 行为 |
|------|------|-------------|
| `Cannot Initialize Disasm`（旧 GUI） | 缺少 `dis.dll` | `Init()` → `0` |
| `LoadLibrary` 失败 | 路径错误、架构不匹配（64 位进程加载 32 位 DLL） | `Init()` → `0` |
| `GetProcAddress` 失败 | DLL 版本不兼容、导出名变化 | 释放 DLL，`Init()` → `0` |
| `PdisNew` 返回 null | DLL 内部初始化失败 | 释放 DLL，`Init()` → `0` |
| `Disassemble` 返回 0 | 非法操作码、未 `Init`、非 x86 构建 | 调用方得到长度 0 |
| 集成测试 SKIP（退出码 77） | CI / macOS 无 `dis.dll` | `ctest` 标记跳过，非失败 |

---

## 验证

### 单元测试（任意平台）

```bash
cd modern/build && ctest -R disasm --output-on-failure
```

覆盖：`GetOp`（mov/push/pop/jmp/xor）、`GetRegister`、`GetOpType`。

### 集成测试（Win32 x86 + dis.dll）

```bat
set IDR_DIS_DLL=C:\IDR\dis.dll
cd modern\build
ctest -R disasm --output-on-failure
```

对 5 组固定字节序列验证长度与助记符。

---

## 与旧版差异

| 项 | 旧版 `Disasm.cpp` | modern |
|----|-------------------|--------|
| 线程同步 | `TCriticalSection` | `std::mutex` |
| DIS 实例 | 全局 `DIS` 指针 | `MDisasm::dis_` 成员 |
| 内联 asm | Borland `asm { }` | `disasm_dis_layout.h` 指针读取 |
| `Disassemble(adr)` | 依赖全局 `Code` + `Adr2Pos` | 暂返回 0；由 PE 模块提供缓冲后接入 |
| `EvaluateOperandSize` 硬编码指针 | 依赖 DLL 加载基址 | 与旧版相同限制 |

---

## 后续（T-100 可选）

用开源 x86 库（Zydis / distorm）替换 `dis.dll`，消除 32 位 DLL 与 vtable 依赖。
