# zfsfix — 严格只读的 OpenZFS 池重建与选择性文件恢复工具

**语言 / Language**: [English](README.md) | **简体中文**

`zfsfix` 是一款基于 **FreeBSD / C11** 编写的独立只读 **OpenZFS 2.x** 数据恢复与取证工具，专门用于处理**单盘 ZFS 数据盘被系统安装程序误销毁并重建新池（例如安装系统时误将数据盘格式化为新的 `zroot`）**的事故场景。

工具采用**四阶段、对源盘零写入**的恢复架构：
1. **Phase 0（`probe` 只读勘测）**：解析当前 GPT 分区表，评估新池实际写入了多少字节，全盘采样检测是否发生过 NVMe TRIM，并快速搜寻盘头/盘尾幸存的旧 VDEV Label。
2. **Phase 1（`scan` 深度扫描与 TXG 审计）**：Layer A 扫描幸存标签与全部历史 Uberblock；若 4 个旧标签全部被原地覆盖，则启用 Layer B 多线程全盘扫描未压缩及 LZ4 压缩的 `objset_phys_t` 块并合成 MOS 锚点；自动审计各 TXG 下的 Dataset 健康度并生成状态文件（`.state`）。
3. **Phase 2（`mount-ro` 零写入虚拟重建验证）**：在内存中合成 L0~L3 标签，通过 FreeBSD 原生 **GEOM Gate**（`/dev/ggate<N>`，`G_GATE_FLAG_READONLY`）暴露为只读虚拟块设备，让原生 OpenZFS 内核（`zpool import -o readonly=on`）零风险验证整池恢复，**绝不向物理源盘写入任何字节**。
4. **Phase 3（`list` / `verify` / `extract` 清单校验与按需提取）**：针对目标存储空间不足以放下整盘数据的场景，先生成并校验完整的文件清单（`files.tsv`），再根据用户提供的文件/目录列表（命令行参数或 `--list-file`）精确提取所需文件。

---

## ⚠️ 安全承诺与使用前提

- **对源盘严格 `O_RDONLY` 只读**：工具内所有子命令均仅以 `O_RDONLY` 打开源设备，**绝对不会向源盘写入任何字节**。
- **Phase 2 双层只读保护**：虚拟设备 `/dev/ggate<N>` 以 `G_GATE_FLAG_READONLY` 创建，并在服务循环中对所有非读 BIO 请求强制返回 `EROFS`。
- **立即止损**：运行本工具前，请务必确认被误创建的新池（如 `zroot`）已导出（`zpool export`），切勿对其执行写入、`zpool trim`、`zpool scrub` 或 `zpool upgrade`。
- **客观物理边界说明**：
  - **NVMe TRIM / Discard**：若安装器或 `autotrim` 对 NVMe 触发了整盘 TRIM，主控会将未分配 LBA 返回全 `0`，软件层无法恢复；Phase 0（`probe`）会在第一时间通过全盘采样给出明确判断。
  - **加密盘**：Phase 3 独立提取引擎目前面向未加密的单盘 stripe 池；若开启过 ZFS 原生加密但元数据幸存，仍可通过 Phase 2（`mount-ro`）交由 FreeBSD 原生 OpenZFS 加载密钥并只读导入。

---

## 架构与核心设计原理

### 为什么被覆写重建的 ZFS 数据盘往往仍可恢复？

1. **新旧分区边界错位常使旧 L2 / L3 标签幸存**：
   OpenZFS on Linux 整盘创建 ZFS pool 时，会在盘尾保留 **8 MiB 的 `Solaris Reserved` 分区**，旧 pool 的 L2 / L3 标签位于距盘尾约 8.5 MiB 处；而 FreeBSD 安装器通常会将 `freebsd-zfs` 分区拉到盘尾，新标签写在盘尾最后 512 KiB，从而令旧 L2 / L3 标签（含完整 XDR `nvlist` 与 32 个历史 Uberblock）完整幸存。
2. **嵌入式标签校验和反推精确分区起点**：
   每个 256 KiB VDEV Label 尾部嵌入了以 `vdev_label_offset(psize, l, rel_offset)` 作为 verifier 的 SHA-256 校验和。结合 `nvlist` 中的 `asize`（`psize = asize + 4 MiB + 512 KiB`）与校验通过的标签号（`L0`~`L3`），可精确到字节反推出原分区起始偏移 `part_start`。
3. **块指针自校验 + 多副本自动容灾**：
   每个 ZFS `blkptr_t` 自带 256-bit 校验和与最多 3 份 DVA 副本（MOS 与核心元数据默认 `copies=2/3`）。当某块的第 0 副本被新池覆盖时，读取引擎会自动回退尝试 `dva[1]` 与 `dva[2]`。
4. **4 个旧标签全毁时的兜底机制（Layer B）**：
   `scan --deep` 启动多线程按 4 KiB 对齐扫描全盘，识别未压缩与 OpenZFS LZ4 压缩的 `objset_phys_t`（`DMU_OST_META` 与 `DMU_OST_ZFS`），利用内部 `os_meta_dnode.dn_blkptr[0]` 的 256-bit 校验和交叉验证反推 `part_start`，并在无 Uberblock 时自动合成可信 MOS 根指针以供 Phase 3 提取文件。

### 恢复工作流架构图

```text
  /dev/<disk> (严格 O_RDONLY)
         │
         ▼
  [Phase 0: probe] ──► GPT 分析 + 新池实际写入量 + NVMe TRIM 采样 + 盘头/盘尾 64 MiB 标签快扫
         │
         ▼
  [Phase 1: scan]  ──► Layer A：盘头 512 MiB / 盘尾 64 MiB 标签与 Uberblock 审计
         │             Layer B（--deep）：多线程全盘 objset_phys_t 元数据扫描
         │             产出状态文件：recovery.state（已验证的 part_start、psize、best_ub、nvlist）
         ├──────────────────────────────────────────────────────────┐
         ▼                                                          ▼
  [Phase 2: mount-ro]                                    [Phase 3: list / verify / extract]
   内存合成 L0~L3 标签（仅占 1 MiB）                       容错解析 MOS -> DSL -> ZAP -> SA
   创建只读虚拟盘 /dev/ggateN（G_GATE_FLAG_READONLY）       ├─ list/verify -> 生成 files.tsv（标出完好度）
   原生验证：zpool import -o readonly=on -N -d /dev <pool> └─ extract --list-file wanted.txt --out <目标目录>
```

### 源码模块说明

| 文件 | 核心职责 |
| :--- | :--- |
| `zfs_ondisk.h` | 严格对齐 OpenZFS 2.x 磁盘结构定义（`blkptr_t`、`uberblock_t`、`vdev_label_t`、`objset_phys_t`、`dnode_phys_t`、`dsl_dir_phys_t`、`dsl_dataset_phys_t`、MicroZAP/FatZAP、SA、GPT），含编译期 `_Static_assert` 尺寸校验。 |
| `zfs_crypto.h` / `zfs_crypto.c` | 校验和引擎（`fletcher2`、`fletcher4`、大端字序 `sha256`、`sha512/256`、Label/Gang 嵌入式校验验证与签章）与解压引擎（`off`、`empty`、`lz4`、OpenZFS magicless `zstd`、`gzip1-9`、`lzjb`、`zle`、embedded BP 解码）。 |
| `zfs_nvlist.h` / `zfs_nvlist.c` | 带完整边界检查的独立 XDR `nvlist` 解析器，用于解析 VDEV Label 与 MOS `config` 对象。 |
| `zfs_io.h` / `zfs_io.c` | 严格 `O_RDONLY` 磁盘读取器（自动处理 FreeBSD GEOM 字符设备扇区对齐与 `DIOCGMEDIASIZE`/`DIOCGSECTORSIZE`）、2048 桶元数据块缓存、多副本 DVA 自动切换、Gang 块（512B~4096B 头）、Large Dnode（最大 16 KiB）、容错 MicroZAP/FatZAP 读取与 8 字节对齐 SA（含 spill block）解析。 |
| `zfs_scan.h` / `zfs_scan.c` | Phase 0（`probe`）与 Phase 1（`scan` Layer A & 多线程 Layer B）、递归 DSL Dataset/Snapshot 枚举、TXG 健康度体检表及 `.state` 状态文件持久化。 |
| `zfs_ggate.h` / `zfs_ggate.c` | Phase 2（`mount-ro`）：内存中 L0~L3 标签合成器（精确签章 `vl_be`、`vl_vdev_phys`、`vl_uberblock`）与 FreeBSD GEOM Gate 只读请求服务循环。 |
| `zfs_fs.h` / `zfs_fs.c` | Phase 3（`list`、`verify`、`extract`）：带环路保护的容错目录遍历、全文件数据块校验、支持多种格式的 `--list-file` 解析器、受损块自动填零并记录精确字节范围、权限与修改时间还原。 |
| `main.c` & `Makefile` | 统一命令行入口与 FreeBSD `clang`（`-std=gnu11`）构建配置。 |

### 支持特性与当前边界

- **已支持**：单盘 stripe vdev（`vdev_id == 0`）、`ashift` 9~13、Large Dnode、embedded `blkptr_t`、Gang 块、快照（Snapshots）、MicroZAP 与 FatZAP（内嵌及外部指针表）、SA bonus + spill block、传统 `DMU_OT_ZNODE`、压缩算法（`off`、`empty`、`lz4`、`zstd`、`gzip-1..9`、`lzjb`、`zle`）、校验算法（`off`、`fletcher2`、`fletcher4`、`sha256`、`sha512`）。
- **Phase 3 独立引擎暂未涵盖**：多盘条带/RAIDZ、ZFS 原生加密解密、`blake3` / `skein` / `edonr` 校验和（若旧池使用了上述特性且标签幸存，可直接通过 **Phase 2 `mount-ro`** 交由 FreeBSD 原生 OpenZFS 内核完整解析）。

---

## 编译指南（FreeBSD）

### 依赖环境
- FreeBSD 基础系统：`/usr/bin/clang`、`libz`、`libcrypto`、`geom_gate` 内核模块
- `/usr/local` 压缩库：`liblz4`、`zstd`（如未安装可执行 `pkg install liblz4 zstd`）

### 编译与清理
```sh
cd zfsfix
make
```

清理编译产物：
```sh
make clean
```

---

## 分步使用指南

> 以下示例以 `/dev/ndaX` 代指被误格式化的源盘设备（如 `/dev/nda0`、`/dev/da1` 或磁盘镜像文件），以 `datapool` 代指原 ZFS 池名。由于 FreeBSD 原始磁盘设备权限限制，读取原始设备需使用 `sudo`。

### Phase 0：快速只读勘测与 TRIM 检测
查看当前 GPT 分区布局、误建新池实际写入的数据量、采样判断是否发生过整盘 TRIM，并快速搜寻盘头/盘尾 64 MiB 内的旧标签：
```sh
sudo ./zfsfix probe /dev/ndaX --pool datapool
```

### Phase 1：深度扫描与历史 TXG 健康审计
扫描盘头 512 MiB 与盘尾 64 MiB，按 TXG 从新到旧审计 `datapool` 的 MOS 与各个 Dataset 健康状况，并将最优恢复锚点保存至 `recovery.state`：
```sh
sudo ./zfsfix scan /dev/ndaX --pool datapool --state recovery.state
```

如果 Layer A 未找到任何幸存的旧 VDEV 标签（4 个标签均被原地覆盖），请启动 Layer B 多线程全盘元数据扫描：
```sh
sudo ./zfsfix scan /dev/ndaX --pool datapool --state recovery.state --deep --threads 8
```

### Phase 2：零写入虚拟叠加层重建验证（可选，强烈建议先测）
在内存中合成 `datapool` 的 4 个标签，暴露为只读虚拟盘 `/dev/ggate0`（**对 `/dev/ndaX` 零写入**）：

终端 1（保持运行）：
```sh
sudo ./zfsfix mount-ro --state recovery.state
```

终端 2（使用 FreeBSD 原生 OpenZFS 只读验证）：
```sh
# 1. 验证合成的 VDEV 标签
sudo zdb -l /dev/ggate0

# 2. 以严格只读模式导入池（不自动挂载）
sudo zpool import -o readonly=on -N -d /dev datapool

# 3. 检查整池状态与数据集/快照列表
zpool status datapool
zfs list -r -t all datapool

# 4. 只读挂载某个数据集直接检查或拷出数据
sudo mkdir -p /mnt/recover
sudo mount -t zfs -o ro datapool /mnt/recover

# 5. 使用完毕后安全卸载并导出
sudo umount /mnt/recover
sudo zpool export datapool
# 最后在终端 1 按 Ctrl-C 自动销毁 /dev/ggate0
```

### Phase 3a：扫描并校验完整文件列表（不占用目标恢复空间）
若 Phase 2 无法完整导入，或者你想先确认完整的文件清单和每个文件的完好度再挑选恢复：

1. **快速元数据列表模式**（秒级~数十秒列出所有目录、文件、大小与修改时间）：
   ```sh
   sudo ./zfsfix list --state recovery.state --out files.tsv
   ```
2. **全量数据块校验模式**（逐块验证所有文件的 256-bit ZFS 校验和，明确标记 `INTACT` / `PARTIAL` / `DAMAGED`）：
   ```sh
   sudo ./zfsfix verify --state recovery.state --out files_verified.tsv
   ```
   常用过滤参数：
   - `--dataset datapool/media`：仅扫描指定数据集
   - `--path /Documents`：仅扫描指定子目录
   - `--snapshots`：包含历史快照

#### 清单文件格式说明（`files.tsv`）
```tsv
# STATUS	TYPE	SIZE	MTIME	BLOCKS_OK/TOT	DATASET	PATH
OK	DIR	0	2026-01-15 18:10:02	0/0	datapool	/Photos
INTACT	FILE	4821904	2026-01-15 18:10:02	37/37	datapool	/Photos/IMG_001.jpg
PARTIAL	FILE	104857600	2026-01-14 09:00:11	798/800	datapool	/Backups/archive.tar
```
- `INTACT`：该文件的全部数据块均通过 ZFS 校验和验证，100% 完好。
- `PARTIAL`：文件仅有少量块被覆写损坏，其余完好部分仍可提取（损坏块会自动填零并输出精确字节偏移）。
- `DAMAGED`：文件所有数据块均无法通过校验。
- `META_OK` / `META_PARTIAL`：快速 `list` 模式状态（仅验证了 dnode 元数据可读，尚未校验数据块）。
- `META_ERR` / `DIR_ERR`：对应 dnode 或目录 ZAP 块受损不可读。

### Phase 3b：按输入的文件列表选择性恢复
新建文本文件 `wanted.txt`，放入你希望恢复的文件或目录。支持以下 **3 种格式自由混写**（自动忽略 `#` 注释与空行）：

```text
# 1. 指定 数据集:/路径（目录会自动递归恢复）
datapool:/Photos/2026
datapool/work:/Projects/report.pdf

# 2. 仅写路径（匹配非快照数据集，或配合 --dataset 指定默认数据集）
/Documents/important.docx

# 3. 直接把从 files.tsv / files_verified.tsv 里 grep 筛选出来的整行粘贴进来！
INTACT	FILE	4821904	2026-01-15 18:10:02	37/37	datapool	/Photos/IMG_001.jpg
```

推荐工作流（配合 `grep` 筛选 + `--dry-run` 核算空间）：
```sh
grep -E "Photos|Documents" files_verified.tsv > wanted.txt

# 第一步：先演练校验并统计总空间占用（不写任何文件）
sudo ./zfsfix extract --state recovery.state --list-file wanted.txt --dry-run

# 第二步：确认目标盘空间充足后，提取到另一块安全盘的目录（切勿写回源盘！）
sudo ./zfsfix extract --state recovery.state --list-file wanted.txt --out /mnt/recovery_out
```

也支持直接在命令行指定路径：
```sh
sudo ./zfsfix extract --state recovery.state --out /mnt/recovery_out datapool:/Documents/taxes.pdf datapool:/Photos/2026
```

---

## 命令行参数速查表

| 子命令 | 参数选项 | 功能说明 |
| :--- | :--- | :--- |
| `probe <设备>` | `--pool <池名>` | Phase 0 只读勘测：GPT、新池写入量、TRIM 采样、盘头/盘尾 64 MiB 旧标签快扫。 |
| `scan <设备>` | `--pool <池名>`、`--state <文件>`（默认 `recovery.state`）、`--deep`、`--threads <N>`（默认 `4`） | Phase 1 深度扫描：Layer A 标签/Uberblock 审计、可选 Layer B 全盘 `objset_phys_t` 扫描，保存状态文件。 |
| `mount-ro`（别名 `reconstruct`） | `--state <文件>`、`--disk <设备>`、`--unit <N>` | Phase 2 零写入 GEOM Gate 虚拟叠加层（`/dev/ggate<N>`）。 |
| `list` | `--state <文件>`、`--disk <设备>`、`--dataset <数据集>`、`--path </目录>`、`--verify-data`、`--snapshots`、`--out <文件>` | Phase 3a 容错遍历目录树，输出 TSV 文件清单，可选逐块校验。 |
| `verify` | 同 `list` | `list --verify-data` 的快捷别名。 |
| `extract` | `--state <文件>`、`--out <目标目录>`、`--list-file <清单文件>`、`--dataset <默认数据集>`、`--disk <设备>`、`--dry-run`、`[路径...]` | Phase 3b 按文件/目录清单选择性恢复，保留目录结构、权限与修改时间。 |

---

## 常见问题排查

- **`cannot open /dev/ndaX read-only: Permission denied`**：FreeBSD 原始块设备权限为 `root:operator 0640`，请使用 `sudo` 运行。
- **`cannot open /dev/ggctl`**：运行 `mount-ro` 前先执行 `sudo kldload geom_gate` 加载内核模块。
- **`probe` 提示 `All sampled blocks are ZERO`**：说明 NVMe 盘大概率执行过整盘 TRIM/Deallocate，数据在物理层已被主控置零。
- **`scan` 未发现旧 VDEV 标签**：追加 `--deep --threads 8` 执行 Layer B 全盘元数据块扫描。
- **`extract` 输出 `[PARTIAL]`**：表示文件内极少数块已被新池覆写，工具会在 `stderr` 打印 `[bad-blk] ... @ offset X..Y` 精确损坏偏移区间，并将受损块填零，其余完好数据仍会完整保留。

---

## 开源协议

本项目基于 **BSD 2-Clause License** 开源，详见 [LICENSE](LICENSE)。
