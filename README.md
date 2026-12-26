# Modules Toolbox (模块工具箱)

[English](#english) | [中文说明](#中文说明)

---

## 中文说明

**Modules Toolbox（模块工具箱）** 是一个专为 **纯 RootShell（无 Magisk、无 KernelSU、无 APatch）** 环境设计的 Android 模块化管理、隐蔽注入与白名单 SU 授权工具箱（`arm64-v8a`）。

它通过用户态 Material 3 双语应用 + 运行时静默内核策略补丁（`rz_sepolicy.ko`）+ 内核 VFS/隐身与白名单驱动（`rs_vfs.ko`）+ Standalone NyaZygisk 核心 + `rs_su` / `rs_sud`，在**不修改 Boot 分区**且**保持 SELinux Enforcing 与零策略加载计数（`enforcing=1, seq=0, policyload=0`）**的前提下，完整提供 Zygisk / Zygisk Next 模块生态、无痕属性伪装与白名单级应用 Root 授权。

> **关于包名 `rs.android.work` 中的 `rs`：** **R**untime **S**tealth（运行时隐身）。

### 核心功能

1. **Zygisk / Zygisk Next 模块生命周期与挂载管理**
   - 集成 Standalone arm64-v8a **NyaZygisk**，支持 **Agent**（向 `init` 注入 `libsys_bridge.so`，`TracerPid=0`）与 **Ptrace** 双模式；核心进程识别基于 `/proc/<pid>/exe` 真实路径与 `PPid`，兼容 `argv[0]` 改名。
   - 支持标准 Deflate 与 **XZ (Method 95)** 模块包安装，内置 `customize.sh` 安装沙盒（导出 `MODID` / `NVBASE`，保留成功时的 `ui_print` 输出，内置 `unshare` / `unzip` / `sha256sum` / BusyBox 垫片）、`action.sh`、`post-fs-data.sh`、`system.prop`（自动裁剪首尾空白）、`service.sh` 与 `sepolicy.rule` 解析。
   - 兼容 **KernelSU WebUI**（`window.ksu` JS 桥接、应用列表与图标接口、文件选择器与 DOM 诊断）。
   - 提供三种模块挂载模式：**`VFS`**（无 `/proc/mounts` 痕迹）、**`OFS`**（OverlayFS 目录合并，支持新增文件）与 **`VFS+OFS`**（智能分流：含新增文件/链接/目录的子目录挂 OverlayFS，自动将 `system/{vendor,product,system_ext,odm}` 折叠至对应真实分区子目录避免误挂分区根，其余系统替换文件走 `rs_vfs` 并补齐双向路径别名）。

2. **内核级零痕迹隐身与 XP 预编译隐藏**
   - **`bl_fast` / `kprobe` 双模式内核隐藏**：通过 `rs_vfs.ko` 的 `se_mode` 模块参数显式切换，动态屏蔽注入策略引入的自定义 SELinux 上下文与权限探测侧信道。
   - **XP 框架预编译痕迹隐藏**：将 Vector 的 `dex2oat32/64` 镜像至独立随机 `0711` 隐藏目录（保持 `/data/adb` `0700` 不变，避免非 root `artd` 遭遇 DAC 拒绝），通过 `rs_vfs` 的 `exec_only` 规则无挂载接管，并在软重启后清理全局命名空间绑定挂载，消除 `/proc/*/mountinfo` 中的 `/adb/` 痕迹。

3. **白名单制 App SU 授权（无需弹窗，未授权应用不可见）**
   - 在 **「App 授权」** 页按 UID 白名单开关管理应用 Root 权限（内置 `suLoading` 加载态防误触保护，最多支持 512 个 UID）；白名单变更实时热同步进内核与守护进程，无需软重启。
   - 未授权应用探测 `/system/bin/su` 等路径均返回真实 `ENOENT`；授权后通过 `rs_su` ↔ `rs_sud` 拿到 `u:r:rs_core:s0` 的完整 `uid=0` 权限（支持 `-lp` / `-mp` / `-mM` 等合并短参数），交互式终端自动分配独立伪终端（完整支持 Ctrl-C / 作业控制 / 窗口缩放）。
   - `rs_sud` 默认保留 Android 类路径环境变量（`BOOTCLASSPATH` / `DEX2OATBOOTCLASSPATH` / `SYSTEMSERVERCLASSPATH` / `STANDALONE_SYSTEMSERVER_JARS` 等，并支持从守护进程自身环境兜底）以兼容 `app_process`；客户端断开时通过 `POLLRDHUP` + `SIGCHLD` self-pipe 及时终止子进程并回收僵尸进程；二进制更新或处于 `(deleted)` 状态时自动平滑热重启主守护进程（不中断运行中的会话）。
   - 工具箱自身继续走底层 Bootstrap SU，与上层白名单 SU 解耦，互不锁死。

4. **无痕属性修改与内置工具**
   - 集成独立编译的 **`resetprop-rs`**（默认优先 `--stealth` 模式，支持 Magisk `-w` / `-n` 语义垫片与模块 `system.prop` 自动加载）。
   - 内置 **`u:r:rs_core:s0` Root 终端** 与右上角 **快捷重启菜单**（重启 / 软重启 / Fastboot / Fastbootd / Recovery / EDL 9008）。

5. **全内核 GKI KMI 矩阵（`5.10` ~ `6.18`）**
   - 覆盖 `android12-5.10` 至 `android17-6.18` 共 8 个 GKI KMI，加载时自动按 `uname -r` 对齐 `.modinfo` 中的 64 字节填充 `vermagic`。

---

### 技术细节：内核模块具体做了什么？

#### 1. `rz_sepolicy.ko`（运行时静默 `policydb` 补丁）
`rz_sepolicy.ko` 仅在初始化阶段运行一次，应用完毕后即可自动 `rmmod`，不在 `/proc/modules` 中常驻：
1. **符号动态解析**：通过临时注册 `kprobe` 获取 `kallsyms_lookup_name` 地址后立即卸载，再解析未导出的 `selinux_state`、`avtab_node_cachep`、`avc_ss_reset`、`avtab_search_node`、`ebitmap_set_bit`、`symtab_insert` 等内部接口。
2. **动态扩容 `policydb` 类型表与约束展开**：
   - 在 `policy_mutex` 锁保护下，通过 `kvcalloc` 扩容 `sym_val_to_name[SYM_TYPES]`、`type_val_to_struct` 与 `type_attr_map_array`，配合 `smp_wmb()` 与 `synchronize_rcu()` 安全替换并释放旧表，注册独立域 **`rs_core`**（绑定 `domain`、`mlstrustedsubject`、`mlstrustedobject` 与角色 `r`）和文件类型 **`zygisk_file`**；
   - **同步遍历 `p_classes` 下全部 `cls->constraints` 与 `cls->validatetrans` 的 `CEXPR_NAMES` 表达式位图（`e->names`）**，确保新增域能合法跨过 Android MLS 沙盒类别（`:cXXX`）进行 Socket 连接与 `SCM_RIGHTS` 文件描述符传递。
3. **规则链注入与静默 AVC 刷新**：
   - 向 `te_avtab` 有序哈希桶插入最小权限规则（含 `shell -> rs_core` 域切换桥、`domain -> rs_core: fifo_file` 管道透传以支持 `pm install` / `cmd` 等跨进程 FD 调用、Zygisk/ZN 核心与原生守护通信权限、`artd/installd -> dex2oat: process2 nosuid_transition`、`rs_core -> kernel:security compute_av/check_context`、`rs_core -> devpts:chr_file` 等）以及解析合并后的模块 `extra.rules`（支持 `self` 关键字，最大 512KB）；
   - 最后仅调用 `avc_ss_reset(pol->latest_granting)` 使内核态 AVC 缓存失效，**不修改 `enforcing`、不递增 `latest_granting`、不触发 `selinux_status` 更新**，因此 `/sys/fs/selinux/status` 对外始终呈现 `enf=1, seq=0, policyload=0`。

#### 2. `rs_vfs.ko`（VFS 路径重定向、无陷阱 SELinux 隐身与白名单 SU）
`rs_vfs.ko` 负责所有常驻内核态拦截，核心包含三套机制：
1. **O(1) 哈希 VFS 路径与执行重定向**：
   - 将规则存入固定 pool + 1024 槽位 FNV-1a 哈希表（最多 2048 条规则，384 字节路径上限）；
   - 在 `do_filp_open`、`filename_lookup`、`do_execveat_common` 挂载 `kprobe` 前置处理函数，对命中规则的短路径（`fn->name == fn->iname` 且 `fn->uptr != NULL`）原位改写 `fn->iname`；
   - 支持 **`exec`（`exec_only`）** 标记：当仅有 `exec_only` 规则（如 Vector 的 `dex2oat32/64`）时，完全不挂载 `do_filp_open` 与 `filename_lookup`，对系统正常文件读写零开销。
2. **双模 SELinux 侧信道隐身（`bl_fast` / `kprobe`）**：
   - 通过 `se_mode=bl_fast|kprobe` 模块参数显式选择模式；
   - **`bl_fast` 模式（Linux 6.1+ 默认，零 `BRK` 异常延迟）**：初始化时先做 5 重安全校验（确认 `write_op` 槽位索引、`CONFIG_CFI_CLANG` 下逐位比对 `-4` 字节 kCFI 类型哈希与 `aarch64_insn_patch_text_nosync` 签名、精确匹配唯一 `ldur + brk + blr` 间接调用点、检查 `±128MB` `bl` 编码范围），全部通过后通过 `stop_machine()` + `aarch64_insn_patch_text_nosync()` 原子替换三处调用指令（任一点失败均自动回滚已改写指令）：
     - `selinux_transaction_write` 中间接入调用 `write_op[ino]` 的 `blr` 指令 → `bl rs_stw_dispatch`（同时拦截 `/sys/fs/selinux/context`、`/sys/fs/selinux/access` 及 `create`/`relabel`/`user`/`member`/`validatetrans`，按 `min(size, 4096)` 逐 token 扫描防止空格填充绕过）；
     - `selinux_setprocattr` 中调用 `security_context_to_sid` 的 `bl` 指令 → `bl rs_hook_scts`（拦截 `/proc/self/attr/sockcreate` 等属性探测）；
     - `selinux_inode_setxattr` 中调用 `security_context_to_sid` 的 `bl` 指令 → `bl rs_hook_scts`（拦截 xattr 上下文探测）。
     - 使用跨核安全的 `atomic_long_t` `rs_inflight` 计数及栈上局部伪造缓冲区保证并发与卸载安全（`rmmod` 时先恢复原指令并配合 `synchronize_rcu()` 等待 `inflight` 归零）。
   - **过滤策略**：对应用 UID（`uid % 100000 >= 10000`）且上下文类型（严格解析至首个 NUL 字节，防止嵌入式 NUL 探测）命中 `zygisk_file`、`rs_core`、`xposed_file`、`xposed_data` 或模块新增类型时，替换为不存在类型使内核返回标准 `-EINVAL`；在 `sel_write_access` 返回时根据初始化阶段从 `policydb` 动态解析出的权限位掩码，抠除注入到原生系统域的非原厂 `allowed` 权限位（含 `artd/installd -> dex2oat` 的 `process2:nosuid_transition`）；
   - **`kprobe` 模式（< 6.1 自动回退或设置页手动指定）**：注册 `security_context_to_sid_core`（或 `security_context_to_sid`）`kprobe` 与 `sel_write_access` `kretprobe`。
3. **动态内核态 SU 白名单**：
   - 通过 `0600` 权限的 `module_param_cb`（`su_target`、`su_uids`，最多 512 个 UID）维护由 `rcu_assign_pointer` + `synchronize_rcu` 保护的不可变白名单快照；规则重载时同步携带 `su_target` / `su_uids`，避免白名单短暂空窗；
   - 仅当 `su_uids` 非空时按需注册 `getname_flags`（`kretprobe`）、`do_execveat_common`（`kprobe`）及 `__arm64_sys_faccessat` / `__arm64_sys_faccessat2`（`kretprobe`，`pagefault_disable` + `strncpy_from_user`）；白名单为空时自动注销探针；
   - 入口先按 `current_uid()` 精确比对白名单（跳过 `uid == 0`），非白名单 UID 直接跳出返回真实 `-ENOENT`；
   - 配合用户态 **`rs_su`**（随机 16 位隐藏目录 `/data/<rand16>/su`，`0711`/`0755` `system_file`）与 **`rs_sud`**（运行于 `u:r:rs_core:s0`，随机抽象 Unix Socket、`SO_PEERCRED` 强制校验调用 UID、`SCM_RIGHTS` 传递调用方 FD、交互式终端自动分配 `/dev/ptmx` + `/dev/pts/*` + `TIOCSCTTY` 与窗口同步）。

---

## English

**Modules Toolbox** is an Android module management, stealth injection, and whitelist-based SU authorization toolkit (`arm64-v8a`) built specifically for **pure RootShell environments (without Magisk, KernelSU, or APatch)**.

By combining a bilingual Material 3 app with silent in-memory policy patching (`rz_sepolicy.ko`), an in-kernel VFS/stealth/SU-whitelist module (`rs_vfs.ko`), standalone NyaZygisk, and `rs_su` / `rs_sud`, it delivers full Zygisk / Zygisk Next module capabilities, stealth property spoofing, and per-app SU access **without modifying boot images and while keeping SELinux Enforcing untouched (`enforcing=1, seq=0, policyload=0`)**.

> **Package ID `rs.android.work`:** `rs` stands for **R**untime **S**tealth.

### Key Features

- **Zygisk / Zygisk Next & Module Lifecycle**: Standalone arm64-v8a NyaZygisk (Agent mode with `TracerPid=0` on PID 1, or classic Ptrace mode), tracked via `/proc/<pid>/exe` to handle `argv[0]` renaming; standard Deflate & XZ (Method 95) module installation; `customize.sh` sandbox (`MODID` / `NVBASE` exported and `ui_print` output preserved), `action.sh`, `post-fs-data.sh`, trimmed `system.prop`, `service.sh`, `sepolicy.rule`, and KernelSU-compatible WebUI.
- **Flexible Mount Modes**: **`VFS`** (zero `/proc/mounts` traces, bidirectional partition aliases), **`OFS`** (OverlayFS for new files/directories), and **`VFS+OFS`** (hybrid: OverlayFS only for subdirectories adding new files/symlinks/dirs while folding `system/{vendor,product,system_ext,odm}` into their real partition subdirectories, `rs_vfs` for existing-file replacements).
- **Kernel Stealth & Xposed dex2oat Hide**: Switchable **`bl_fast`** (zero-trap) and **`kprobe`** kernel stealth modes via the `se_mode` module param, plus independent Vector `dex2oat32/64` staging into a randomized `0711` directory (keeping `/data/adb` `0700` to avoid non-root `artd` DAC denials) with `process2:nosuid_transition` granted and masked from app probes, and PID 1/Zygote namespace cleanup.
- **Whitelist App SU Access**: No popups and zero exposure to unlisted apps (`/system/bin/su` returns `ENOENT`), with a loading guard on the App Access tab and up to 512 UIDs. Whitelisted apps connect to `rs_sud` over a randomized abstract socket authenticated via `SO_PEERCRED`, with `SCM_RIGHTS` FD forwarding, combined short flags (`-lp`/`-mp`/`-mM`), Android classpath env preservation (`BOOTCLASSPATH`, `DEX2OATBOOTCLASSPATH`, `SYSTEMSERVERCLASSPATH`, `STANDALONE_SYSTEMSERVER_JARS` with daemon-env fallback for `app_process`), disconnect-triggered child cleanup (`POLLRDHUP` + `SIGCHLD` self-pipe), prompt zombie reaping, MD5/`(deleted)` listener hot-restart, and a dedicated PTY relay (`TIOCSCTTY` + `TIOCSWINSZ`) for interactive shells. Modules Toolbox itself continues using the underlying bootstrap SU.
- **Stealth Properties & Built-in Utilities**: Integrates standalone `resetprop-rs` (`--stealth` writes + Magisk `-w`/`-n` shim), built-in `u:r:rs_core:s0` Root Terminal, Quick Reboot menu (`Reboot`, `Soft Reboot`, `Fastboot`, `Fastbootd`, `Recovery`, `EDL 9008`), and pre-built `.ko` matrix for GKI `android12-5.10` through `android17-6.18` with runtime 64-byte `vermagic` alignment.

### Technical Architecture (Kernel Internals)

- **`rz_sepolicy.ko`** (one-shot, auto-unloaded via `rmmod`):
  - Resolves unexported SELinux symbols (`selinux_state`, `avtab_node_cachep`, `avc_ss_reset`, `avtab_search_node`, `ebitmap_set_bit`, `symtab_insert`) via transient `kprobe(kallsyms_lookup_name)`.
  - Under `policy_mutex`, expands `policydb` type arrays with RCU synchronization (`smp_wmb()` + `synchronize_rcu()`), adds `rs_core` (`domain`, `mlstrustedsubject`, `mlstrustedobject`, role `r`) and `zygisk_file`, and **synchronizes `CEXPR_NAMES` bitmaps (`e->names`) across all `cls->constraints` and `cls->validatetrans` entries** so `rs_core` can communicate across app MLS category ranges.
  - Inserts minimal TE rules (`te_avtab`, including `domain -> rs_core: fifo_file` for cross-process pipe passing such as `pm install`, and `artd/installd -> dex2oat: process2 nosuid_transition`) plus module `extra.rules` (up to 512KB, supporting `self`), then calls `avc_ss_reset(pol->latest_granting)` without bumping `latest_granting` or `selinux_status`, leaving `seq=0, policyload=0`.
- **`rs_vfs.ko`** (resident VFS, stealth & SU engine):
  - **VFS Redirection**: 1024-bucket FNV-1a O(1) hash table (`2048` max rules) rewriting `struct filename->iname` in `do_filp_open`, `filename_lookup`, and `do_execveat_common`. Supports `exec_only` entries without registering `open`/`lookup` probes.
  - **Dual-mode SELinux Stealth (`se_mode=bl_fast|kprobe`)**:
    - `bl_fast` (6.1+ default): validates `write_op` slots, `-4` byte `CONFIG_CFI_CLANG` hashes, unique `ldur+brk+blr` pattern, and `±128MB` branch range, then atomically patches via `stop_machine()` + `aarch64_insn_patch_text_nosync()` (rolling back previously patched sites on partial failure) at `selinux_transaction_write`'s indirect `blr` (scanning tokens up to `min(size, 4096)`) and `security_context_to_sid` call sites in `selinux_setprocattr` and `selinux_inode_setxattr`, tracked by migration-safe `atomic_long_t` `rs_inflight` counters with `synchronize_rcu()` on unload and stack-local fake request buffers. Sanitizes custom types up to the first NUL byte and masks added native-domain permissions (including `artd/installd -> dex2oat` `process2:nosuid_transition`) on `sel_write_access` responses for app UIDs (`>= 10000`).
    - `kprobe` (< 6.1 fallback or selectable): hooks `security_context_to_sid_core` / `security_context_to_sid` and `sel_write_access`.
  - **Dynamic SU Whitelist**: `0600` RCU-swapped `su_target`/`su_uids` callbacks (up to 512 UIDs) dynamically attach/detach `getname_flags`, `do_execveat_common`, and `__arm64_sys_faccessat`/`faccessat2` probes only when at least one UID is authorized.

---

### 独立编译说明 / Build Scripts

```bash
# 1. Rebuild Standalone NyaZygisk (arm64-v8a)
./tools/build_nyazygisk.sh

# 2. Rebuild standalone resetprop (Enginex0/resetprop-rs, arm64-v8a)
./tools/build_resetprop.sh

# 3. Rebuild rs_su & rs_sud (arm64-v8a, NDK 27.2)
./tools/rs_su/build_rs_su.sh

# 4. Rebuild GKI 5.10 ~ 6.18 kernel module matrix (requires Docker + ddk-min)
./kernel/build_all_kmi.sh

# 5. Build Android APK (note: steps 1~4 must run first locally; GitHub Actions builds all binaries & 8 KMIs from source automatically)
./gradlew assembleDebug
```

---

### 鸣谢 / Acknowledgements

本项目在实现与适配过程中参考或集成了以下优秀的开源项目与工具：

- **[SKRoot / SKRoot-linuxKernelRoot](https://github.com/abcz316/SKRoot-linuxKernelRoot)** — 底层 RootShell 测试环境与内核 Patch 行为分析参考
- **[NyaZygisk](https://github.com/HSSkyBoy/NyaZygisk)** — 独立 Zygisk / Zygisk Next 注入引擎（基于 [NeoZygisk](https://github.com/JingMatrix/NeoZygisk)）
- **[Vector](https://github.com/JingMatrix/Vector)** (formerly LSPosed) — 现代 Xposed/ART Hook 框架适配及 `dex2oat` / 寄生机制参考
- **[OhMyKeymint](https://github.com/Ylarod/OhMyKeymint) / CustomMyKeymint** — KeyMint 自定义实现、`compute_av` 与 `resetprop` 属性伪装适配参考
- **[resetprop-rs](https://github.com/Enginex0/resetprop-rs)** — 纯 Rust 独立隐蔽属性修改工具（`--stealth` 写入与 Android 17 权限兼容）
- **[KernelSU](https://github.com/tiann/KernelSU)** — WebUI JS 桥接规范、`policydb` 约束位图同步（`CEXPR_NAMES`）及模块机制参考
- **[APatch](https://github.com/bmax121/APatch) & [KernelPatch](https://github.com/bmax121/KernelPatch)** — 内核态 SELinux 上下文与侧信道隐身思路参考
- **[Magisk](https://github.com/topjohnwu/Magisk)** — `customize.sh` / `system.prop` / `sepolicy.rule` 模块规范与交互参考
- **[ddk-min](https://github.com/ylarod/ddk-min)** — 覆盖 GKI `5.10` ~ `6.18` 的容器化内核模块编译环境
- **[HMA-OSS](https://github.com/frknkrc44/HMA-OSS)** — 应用列表隐藏模块兼容性验证
- **BusyBox / Apache Commons Compress / XZ for Java** — 模块脚本垫片与流式解包依赖

---

## License

This project is licensed under the **GNU General Public License v3.0 (GPL-3.0)**.
Kernel modules under `kernel/` contain **GPL-2.0** Linux kernel interfaces.
