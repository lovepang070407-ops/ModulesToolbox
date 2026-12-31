# Modules Toolbox (模块工具箱)

[English](#english) | [中文说明](#中文说明)

---

## 中文说明

**Modules Toolbox（模块工具箱）** 是一个专为 **纯 RootShell（无 Magisk、无 KernelSU、无 APatch）** 环境设计的 Android 模块化管理、内核级隐身与白名单 SU 授权工具箱（`arm64-v8a`，内置 `arm64-v8a` + `armeabi-v7a` 双架构 Standalone NyaZygisk 核心）。

通过 Material 3 双语应用、运行时静默策略补丁（`rz_sepolicy.ko`）、内核 VFS/隐身/白名单驱动（`rs_vfs.ko`）、Standalone NyaZygisk 与 `rs_su` / `rs_sud`，在**不修改 Boot 分区**且**保持 SELinux Enforcing 与零策略加载计数**的前提下，提供完整的 Zygisk / Zygisk Next 模块生态、无痕属性伪装与精细化 Root 授权能力。

> **关于包名 `rs.android.work` 中的 `rs`：** **R**untime **S**tealth（运行时隐身）。

### 核心功能

1. **Zygisk / Zygisk Next 模块生态与挂载管理**
   - 集成 Standalone 双架构（`arm64-v8a` + `armeabi-v7a`）**NyaZygisk**，支持 **Agent** 与 **Ptrace** 双注入模式及应用层软重启。
   - 支持 Deflate 与 XZ 模块包安装；内置兼容 **BusyBox `ash`** 的模块脚本执行环境（`customize.sh` / `action.sh` / `post-fs-data.sh` / `service.sh` / `sepolicy.rule`）及 **KernelSU 兼容 WebUI**。
   - 支持 **`VFS`**、**`OFS`**（OverlayFS）与 **`VFS+OFS`** 三种模块挂载模式，并提供透明路径镜像以保证非 Root 应用正常读取替换文件。

2. **内核级隐身与实时防护**
   - 支持 **`none` / `bl_fast` / `kprobe`** 三档 SELinux 隐身模式（6.1+ 默认推荐 `bl_fast` 零陷阱路径），屏蔽新增域与策略增量探测；
   - 支持实时开关：**零宽字符路径拦截 (`hide_zw`)**、**UID 探测隐藏 (`hide_uids`)**、**VFS/OFS 属性与挂载特征伪造 (`spoof_stat`)**、**模块挂载隐身 (`hide_mounts`)**，以及按需开启的框架预编译痕迹隐藏。

3. **白名单制 App SU 授权**
   - 在 **「授权」** 页按 UID 精确开关 Root 权限，无需弹窗；未授权应用完全不可见；
   - 工具箱自身继续走底层 Bootstrap SU，与上层白名单 SU 解耦，互不锁死。

4. **实用工具与排查能力**
   - 集成支持无痕写入的独立版 **`resetprop-rs`**、内置 `u:r:rs_core:s0` Root 终端、快捷重启菜单、实时黑匣子日志与一键诊断报告导出；
   - 设置页提供独立 **实验性排查开关**（不挂载 NyaZygisk、不加载 `rz_sepolicy.ko`、不加载 `rs_vfs.ko`）；
   - 覆盖 `android12-5.10` 至 `android17-6.18` 共 8 个 GKI KMI 内核矩阵。

---

## English

**Modules Toolbox** is an Android module manager, stealth injection suite, and whitelist-based SU toolkit (`arm64-v8a` app with bundled `arm64-v8a` + `armeabi-v7a` standalone NyaZygisk) built for **pure RootShell environments (without Magisk, KernelSU, or APatch)**.

Combining a bilingual Material 3 app with runtime policy patching (`rz_sepolicy.ko`), an in-kernel VFS/stealth/SU driver (`rs_vfs.ko`), standalone NyaZygisk, and `rs_su` / `rs_sud`, it delivers the Zygisk / Zygisk Next ecosystem, stealth property spoofing, and per-app SU access **without modifying boot images while keeping SELinux Enforcing untouched**.

> **Package ID `rs.android.work`:** `rs` stands for **R**untime **S**tealth.

### Key Features

- **Zygisk / Zygisk Next & Module Lifecycle**: Standalone dual-ABI NyaZygisk (Agent & Ptrace modes) with soft reboot; Deflate/XZ module zip installation; BusyBox `ash` compatible script execution (`customize.sh`, `action.sh`, `post-fs-data.sh`, `service.sh`, `sepolicy.rule`); KernelSU-compatible WebUI; and **`VFS` / `OFS` / `VFS+OFS`** mount modes.
- **Kernel Stealth & Live Guards**: Switchable **`none` / `bl_fast` / `kprobe`** SELinux stealth modes, plus live toggles for zero-width path guard (`hide_zw`), UID probing stealth (`hide_uids`), VFS/OFS stat/statfs spoofing (`spoof_stat`), mount hiding (`hide_mounts`), and optional `dex2oat` staging.
- **Whitelist App SU Access**: Popup-free per-UID SU authorization (invisible to unlisted apps), decoupled from the underlying bootstrap SU.
- **Utilities & Diagnostics**: Bundled stealth `resetprop-rs`, built-in Root Terminal, Quick Reboot menu, live flight-recorder trace log, one-tap diagnostic report export, experimental A/B toggles, and a full GKI `5.10` ~ `6.18` KMI kernel module matrix.

---

### 编译说明 / Build Scripts

```bash
# 1. Rebuild Standalone NyaZygisk (arm64-v8a + armeabi-v7a)
./tools/build_nyazygisk.sh

# 2. Rebuild standalone resetprop (Enginex0/resetprop-rs, arm64-v8a)
./tools/build_resetprop.sh

# 3. Rebuild rs_su & rs_sud (arm64-v8a)
./tools/rs_su/build_rs_su.sh

# 4. Rebuild GKI 5.10 ~ 6.18 kernel module matrix (requires Docker + ddk-min)
./kernel/build_all_kmi.sh

# 5. Build Android APK (steps 1~4 must run first locally; GitHub Actions builds everything from source automatically)
./gradlew assembleDebug
```

---

### 鸣谢 / Acknowledgements

本项目在实现与适配过程中参考或集成了以下开源项目与工具：

- **[晴雨测试 / QingYuTesting](https://github.com/lovepang070407-ops/QingYuTesting)** — 姊妹项目 / 本工具箱的“御用”红蓝对抗靶场（倒逼 `rs_vfs` 进化到零陷阱 `bl_fast` + `sys_call_table` 的最大功臣 😄）
- **[SKRoot / SKRoot-linuxKernelRoot](https://github.com/abcz316/SKRoot-linuxKernelRoot)** — 底层 RootShell 测试环境与内核 Patch 行为分析参考
- **[Ballast](https://github.com/menhdaoshuu/Ballast)** — 诊断报告格式参考
- **[NyaZygisk](https://github.com/HSSkyBoy/NyaZygisk)** — 独立 Zygisk / Zygisk Next 注入引擎（基于 [NeoZygisk](https://github.com/JingMatrix/NeoZygisk)）
- **[Vector](https://github.com/JingMatrix/Vector)** (formerly LSPosed) — 现代 Xposed/ART Hook 框架适配参考
- **[OhMyKeymint](https://github.com/qwq233/OhMyKeymint)** / **[CustomMyKeymint](https://github.com/ITxiao6666/CustomMyKeymint)** — KeyMint 属性与交互适配参考
- **[resetprop-rs](https://github.com/Enginex0/resetprop-rs)** — 纯 Rust 独立隐蔽属性修改工具
- **[KernelSU](https://github.com/tiann/KernelSU)** — WebUI 桥接规范、`policydb` 约束与模块机制参考
- **[APatch](https://github.com/bmax121/APatch) & [KernelPatch](https://github.com/bmax121/KernelPatch)** — 内核态 SELinux 隐身思路参考
- **[Magisk](https://github.com/topjohnwu/Magisk)** — 模块规范与预编译 BusyBox 组件来源
- **[ddk](https://github.com/Ylarod/ddk)** — 覆盖 GKI `5.10` ~ `6.18` 的容器化内核模块编译环境（`ddk-min`）
- **[HMA-OSS](https://github.com/frknkrc44/HMA-OSS)** — 模块生态兼容性验证
- **BusyBox / Apache Commons Compress / XZ for Java** — 模块脚本垫片与流式解包依赖

---

## License

This project is licensed under the **GNU General Public License v3.0 (GPL-3.0)**.
The following components remain under **GPL-2.0**:
- Kernel modules under `kernel/` (Linux kernel interfaces).
- Prebuilt Magisk BusyBox binary at `app/src/main/assets/bin/busybox`.
