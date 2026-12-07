# GKI SukiSU-Ultra + SUSFS 构建系统

### 这是一个自动构建 GKI 内核的仓库

> 不支持一加 ColorOS14、15 和非 GKI 

> 第一次使用务必 **详细阅读** 以下内容，不要因为懒惰而占用他人时间！

> 使用 Python 辅助构建系统，支持指定 SukiSU-Ultra/SUSFS commit 版本构建


---

## 快速开始

### GitHub Actions

Pixel 6 Pro (`raven`) 的 Android 13 / 5.10.198 / SukiSU 41140 / KPM
已验证配置、产物验收和故障记录见
[专用构建指南](docs/raven-android13-5.10.198-kpm.md)。

当前适配目标是 SukiSU-Ultra v4.3.0-r2 管理器
`SukiSU_v4.3.0-r2_41150-release.apk`（版本号 41150）。构建默认启用 KPM
和 AVC log spoofing；41140 的 raven 运行记录仍作为历史验证保留。

#### 方式一：构建单个版本
1. 进入 **Actions** 页面
2. 选择 **Kernel Build**
3. 点击 **Run workflow**
4. 选择 Android 版本、Kernel 版本和构建选项
5. 可选：指定 SukiSU-Ultra 或 SUSFS 的 commit hash

#### 方式二：构建所有版本
1. 选择 **Build Kernels**
2. 点击 **Run workflow**
3. 设置全局选项（KSU 版本、ZRAM、KPM 等）
4. 默认固定 SukiSU `1cfa57340590971cba7521ed536da8ebbedc5f0a`、管理器版本号 `41150`；
   SUSFS 留空，由 `config/susfs-pins.json` 为每个内核系列选择固定提交。
   单个 SUSFS 提交通常只包含一个系列的补丁，不要跨系列共用。
5. 一次构建以下 **20 个组合**，最多并行 20 个；失败不会取消其余版本。
   默认 KPM 和 AVC log spoofing 开启；6.6 因现有 KPM 实现不支持而自动关闭 KPM。
6. 在运行页面的 **Artifacts** 下载各版本 `kernel-*` 和 `build-summary`。
   包含 AnyKernel3、通用 boot 镜像、独立 SHA256 校验和与构建参数，保留 14 天。
   未配置 `BOOT_SIGN_KEY` 时通用 boot 镜像不签名。
7. 默认不创建 Release、不发送 Telegram。需要发布时勾选 `make_release`；
   仅当全部构建和产物检查通过后发布，使用本次运行独立的 tag。

这里的“全版本”指下表中的仓库构建矩阵，不是 AOSP 历史上每一个 GKI 版本。
除专用指南中的 raven 配置外，其余组合仍需实际编译和设备验证。

```bash
gh workflow run build-kernels.yml -R Asu1tty/GKI_KernelSU_SUSFS \
  --ref codex/full-gki-matrix \
  -f 'kernelsu_version=Stable(标准)' \
  -f kernelsu_commit=1cfa57340590971cba7521ed536da8ebbedc5f0a \
  -f ksu_version_code=41150 -f use_kpm=true -f use_avc_log_spoof=true \
  -f use_zram=false -f BBG=false -f make_release=false -f send_telegram=false
```

### 命令行本地构建

```bash
# 进入构建目录
cd .github/workflows/scripts

# 安装依赖
pip install PyYAML

# 构建单个版本
python build.py --android android14 --kernel 6.1 --sub-level 124 --os-patch 2025-02

# 构建整个矩阵
python build.py --matrix android14-6.1

# 构建所有版本
python build.py --all

# 指定 commit 版本
python build.py --all --ksu-commit abc1234 --susfs-commit HEAD~1

# 列出所有支持的配置
python build.py --list-configs

# 列出预定义构建矩阵
python build.py --list-matrix
```

---

## 构建矩阵

从 `matrix.json` 加载：

| Android | Kernel | Sub Levels | OS Patch |
|---------|--------|------------|----------|
| 12 | 5.10 | 136, 198, 209, 236, X (LTS) | 2022-11 ~ 2025-05 |
| 13 | 5.10 | 198 | 2024-01 |
| 13 | 5.15 | 74, 123, 148, 170, 178, 180 | 2023-01 ~ 2025-05 |
| 14 | 6.1 | 78, 90, 99, 124, 145 | 2024-06 ~ 2025-09 |
| 15 | 6.6 | 50, 66, 102 | 2024-10 ~ 2025-10 |

总计 **20 个版本组合**。GitHub Actions 与命令行 `--all` 共用此矩阵。

---

## 命令行参数

| 参数 | 说明 | 默认值 |
|------|------|--------|
| `--android`, `-a` | Android 版本 (android12/13/14/15) | android14 |
| `--kernel`, `-k` | Kernel 版本 (5.10/5.15/6.1/6.6) | 6.1 |
| `--sub-level`, `-s` | Sub level 版本或 X (LTS) | 124 |
| `--os-patch` | OS Patch Level | 2025-02 |
| `--revision` | Android 12 Revision | - |
| `--ksu-version` | SukiSU-Ultra 版本 (Stable/Dev) | Stable(标准) |
| `--ksu-commit` | 指定 SukiSU-Ultra builtin commit hash | latest |
| `--susfs-commit` | 指定 SUSFS commit (hash 或 HEAD~N) | 按内核系列固定 v2.2.0 提交 |
| `--ksu-version-code` | 钉住内核侧 SukiSU 版本号 (与发布的管理器 APK 对齐) | 41150 |
| `--zram` | 启用 ZRAM (LZ4KD) | False |
| `--no-kpm` | 禁用 KPM | False |
| `--no-avc-log-spoof` | 禁用 AVC log spoofing | False |
| `--bbg` | 启用 Baseband-guard | False |
| `--op8e` | 启用 OnePlus 8E 支持 | False |
| `--bbr` | 设置 BBR 为默认拥塞算法 | False |
| `--no-release` | 不创建 GitHub Release | False |
| `--custom-version` | 自定义版本名称 | - |
| `--matrix`, `-m` | 使用预定义矩阵 | - |
| `--all` | 构建所有配置 | - |
| `--list-configs` | 列出所有支持的配置 | - |
| `--list-matrix` | 列出所有预定义矩阵 | - |
| `--dry-run` | 仅验证配置 | - |
| `--workspace`, `-w` | 工作目录 | /tmp/gki-build |

> **注意**：SukiSU-Ultra 已把 SUSFS 集成从 `main` 分支移到 `builtin` 分支。
> `--ksu-commit` / workflow 里的「指定 KernelSU commit hash」应填写 `builtin` 分支上的
> 提交；当前默认值为 `1cfa57340590971cba7521ed536da8ebbedc5f0a`。填 `main`
> 分支上的 tag/commit（例如 v4.2.0 的 `85eb4a95`）会因缺少 `KSU_SUSFS`
> Kconfig 而构建失败（脚本会提前报错提示）。
>
> SUSFS 侧同样需要固定版本：`builtin` 分支只匹配 SUSFS **v2.2.0**（commit
> `3042e23226e178dc18363a442955a68fd44ede9c`）。更新的 SUSFS（v2.3.0 起）会引用
> `ksu_handle_post_execveat_sucompat` 等 KernelSU 侧新符号，而本仓库不会打
> `kernel_patches/KernelSU/10_enable_susfs_for_ksu.patch`，会直接报链接错误
> `undefined symbol`。已验证可用的组合：
> `android14 / 6.1 / 145 / 2025-09` + `kernelsu_commit` 留空 + `susfs_commit=3042e23`。
>
> **内核侧版本号必须和管理器 APK 对齐**：KernelSU 的 `KSU_VERSION` 由
> `KernelSU/kernel/Makefile` 实时抓取上游 main 分支的提交数算出
> (`40000 + 提交数 - 2815`)，与所编译的 commit 无关，所以它会随时间漂移。
> 例如 SukiSU v4.3.0-r2 的 APK 是 `SukiSU_v4.3.0-r2_41150-release.apk`，配套内核必须
> 同样报告 41150，否则管理器会提示版本不一致。
> 本仓库用 `--ksu-version-code 41150`（workflow 里的「SukiSU 版本号」）把
> `LOCAL_COUNT` 写死，从而固定输出 41150。

---

## 下载

1. **AnyKernel3.zip** - 下载即用！
   - 使用刷入软件，例如 [HorizonKernelFlasher](https://github.com/libxzr/HorizonKernelFlasher/releases) 进行刷写内核

2. **boot.img** - 下载与你内核格式相匹配的（无压缩、gz、lz4）
   - 使用 [Fastboot](https://magiskcn.com/) 刷入

---

## 支持的功能

| 功能 | 说明 |
|------|------|
| [KernelSU](https://kernelsu.org/zh_CN/) | SukiSU 内核Root方案 |
| [SUSFS4](https://gitlab.com/simonpunk/susfs4ksu) | 内核层面辅助 KSU 隐藏的功能补丁 |
| [BBR](https://blog.thinkin.top/archives/ke-pu-bbrdao-di-shi-shi-me) | TCP 拥塞控制算法 |
| [LZ4KD](https://github.com/SukiSU-Ultra/SukiSU_patch/tree/main/other) | 来自华为源码的 ZRAM 算法 |
| [KPM](https://github.com/bmax121/KernelPatch) | 内核模块支持 |
| [AVC log spoofing](https://github.com/SukiSU-Ultra/SukiSU-Ultra) | SUSFS 原生 AVC denial 日志上下文伪装，41150 管理器开关对应 feature id 10003 |
| [Baseband-guard](https://github.com/vc-teahouse/Baseband-guard) | 基带安全防护 |

<details>

<summary>支持的 ZRAM 算法（可在 Scene 切换）</summary>

LZ4K、LZ4HC、deflate、842、lz4k_oplus

</details>

---

## KSU 管理器

使用 SukiSU-Ultra v4.3.0-r2 管理器：
[SukiSU_v4.3.0-r2_41150-release.apk](https://github.com/SukiSU-Ultra/SukiSU-Ultra/releases/download/v4.3.0-r2/SukiSU_v4.3.0-r2_41150-release.apk)。
内核侧版本号固定为 41150；AVC log spoofing 在编译时默认开启，并可由 41150
管理器的开关运行时切换。

---

## 紧急救援指南

> **触发条件**
> 当设备因刷入错误/不兼容的内核无法启动时需执行救援

1. 进入 Fastboot 模式
   - 物理键组合：电源+音量-
   - 或 ADB 命令：`adb reboot bootloader`

2. 执行刷写命令
```bash
fastboot flash boot <boot.img文件全称>
```

---

## 内核版本兼容性说明

### 1. 跨子版本刷机规则

当手机 GKI 主版本为 5.10.x 时（如 5.10.168），可刷写同主版本更高子版本的内核（如 5.10.198）。

关于 **X-lts** 版本，以 `android12-5.10.X-lts-AnyKernel3.zip` 为例：
- **X-lts** 表示长期支持版（子版本号最大，当前示例为 5.10.236）
- LTS 随着 GKI 源码更新，编译版本号将持续递增
- ⚠️ 注意：LTS 虽为最新，但最新版 ≠ 最稳定（如 6.6.x 存在自动重启 BUG）

### 2. 内核版本伪装方法

在 MT 管理器终端执行：
```bash
uname -r | sed 's/^[^-]*//'
```
获取后复制版本号，填入 Action 编译面板即可实现内核版本伪装。

### 3. 定制构建矩阵

编辑 `.github/workflows/config/matrix.json` 添加或修改构建版本：
```json
{
  "android14-6.1": [
    {"sub_level": "124", "os_patch_level": "2025-02"},
    {"sub_level": "145", "os_patch_level": "2025-09"}
  ]
}
```

---

## 构建系统架构

```
.github/workflows/
├── config/
│   └── matrix.json          # 构建矩阵配置
├── scripts/
│   ├── build.py             # 主构建脚本（CLI 入口）
│   ├── kernel_builder.py    # 内核构建核心类
│   ├── config.py            # 配置定义和验证
│   ├── matrix_generator.py  # GitHub Actions 矩阵生成
│   ├── release_generator.py # Release 说明生成
│   └── cache_manager.py     # 构建缓存管理
├── kernel-build.yml         # 单版本构建工作流
└── build-kernels.yml        # 全量构建工作流
```

### 核心组件

| 组件 | 功能 |
|------|------|
| `KernelBuilder` | 内核构建核心类，负责克隆源码、应用补丁、编译、打包 |
| `BuildConfig` | 构建配置数据类，包含所有构建参数 |
| `CacheManager` | 管理 ccache 和构建缓存，支持跨分支复用 |
| `matrix_generator.py` | 为 GitHub Actions 生成构建矩阵 |
| `release_generator.py` | 自动生成 Release 说明 |

### 仓库依赖

| 仓库 | 用途 |
|------|------|
| [SukiSU-Ultra](https://github.com/SukiSU-Ultra/SukiSU-Ultra) |  SukiSU-Ultra 源码和安装脚本 |
| [susfs4ksu](https://gitlab.com/simonpunk/susfs4ksu) | SUSFS 内核补丁 |
| [SukiSU_patch](https://github.com/SukiSU-Ultra/SukiSU_patch) | SukiSU-Ultra 附加补丁（ZRAM 等） |
| [AnyKernel3](https://github.com/WildPlusKernel/AnyKernel3) | 通用刷机包模板 |
| [kernel_patches](https://github.com/Tools-cx-app/kernel_patches) | 内核补丁合集 |
| [Baseband-guard](https://github.com/vc-teahouse/Baseband-guard) | 基带安全防护 |

---

## 更多内容

可以提及您的意见...我会尝试！
