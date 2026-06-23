# Decompile golden fixtures (T-073)

Fixed regression snapshots for `bin/Idr.exe` (Delphi 7 BCB build).

| File | Proc address | Tag |
|------|--------------|-----|
| `0040244C.txt` | `0x0040244C` | `TFMain_Destroy` |
| `00402CE8.txt` | `0x00402CE8` | `TFMain_miExitClick` |
| `0046CB00.txt` | `0x0046CB00` | `TFTypeInfo_bSaveClick` |

- **Manifest**: `manifest.txt` — hex address + tag per proc
- **Test**: `ctest -R decompile_fixture` (~100s; runs full 19-step analyze once)
- **Golden 说明**：2026-06-22 起由 **Zydis 后端**生成（真实反编译输出，非 stub `???`）
- **Regenerate** (after intentional decompiler changes):

```bash
cmake --build modern/build --target idr_decompile_fixture_gen
./modern/build/tests/idr_decompile_fixture_gen /path/to/IDR-repo
```
