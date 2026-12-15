"""构建系统共享配置。

仓库地址、版本枚举、KPM 参数校验和构建配置集中在这里。模块导入时不产生网络请求，
SUSFS 版本号在首次调用 get_susfs_version() 时才从上游读取。
"""
from __future__ import annotations

import logging
import os
import re
import ssl
import urllib.request
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

_logger = logging.getLogger("config")


# ---------------------------------------------------------------------------
# SUSFS 版本
# ---------------------------------------------------------------------------

SUSFS_VERSION_FALLBACK = "v2.3.0"
SUSFS_VERSION_BRANCHES = (
    "gki-android16-6.12",
    "gki-android15-6.6",
    "gki-android14-6.1",
    "gki-android13-5.15",
    "gki-android13-5.10",
    "gki-android12-5.10",
    "main",
)
_SUSFS_VERSION_PATTERN = re.compile(r'#define\s+SUSFS_VERSION\s+"([^"]+)"')
_susfs_version_cache: Optional[str] = None


def get_susfs_version() -> str:
    """从 gitlab.com/simonpunk/susfs4ksu 读取 SUSFS_VERSION（仅供参考），结果缓存。"""
    global _susfs_version_cache
    if _susfs_version_cache is not None:
        return _susfs_version_cache

    context = ssl.create_default_context()
    for branch in SUSFS_VERSION_BRANCHES:
        url = (
            f"https://gitlab.com/simonpunk/susfs4ksu/-/raw/{branch}"
            "/kernel_patches/include/linux/susfs.h"
        )
        try:
            request = urllib.request.Request(
                url, headers={"User-Agent": "GKI-Kernel-Builder"}
            )
            with urllib.request.urlopen(request, context=context, timeout=10) as response:
                match = _SUSFS_VERSION_PATTERN.search(response.read().decode("utf-8"))
        except Exception:
            continue
        if match:
            _susfs_version_cache = match.group(1)
            return _susfs_version_cache

    _susfs_version_cache = SUSFS_VERSION_FALLBACK
    return _susfs_version_cache


# ---------------------------------------------------------------------------
# 版本枚举
# ---------------------------------------------------------------------------

class AndroidVersion(Enum):
    ANDROID12 = "android12"
    ANDROID13 = "android13"
    ANDROID14 = "android14"
    ANDROID15 = "android15"
    ANDROID16 = "android16"
    ANDROID17 = "android17"


class KernelVersion(Enum):
    KERNEL_5_10 = "5.10"
    KERNEL_5_15 = "5.15"
    KERNEL_6_1 = "6.1"
    KERNEL_6_6 = "6.6"
    KERNEL_6_12 = "6.12"
    KERNEL_6_18 = "6.18"


class KSUVersion(Enum):
    STABLE = "Stable(标准)"
    DEV = "Dev(开发)"
    CUSTOM = "Custom(自定义)"


ANDROID_KERNEL_MAP = {
    AndroidVersion.ANDROID12: [KernelVersion.KERNEL_5_10],
    AndroidVersion.ANDROID13: [KernelVersion.KERNEL_5_10, KernelVersion.KERNEL_5_15],
    AndroidVersion.ANDROID14: [KernelVersion.KERNEL_5_15, KernelVersion.KERNEL_6_1],
    AndroidVersion.ANDROID15: [KernelVersion.KERNEL_6_6],
    AndroidVersion.ANDROID16: [KernelVersion.KERNEL_6_12],
    AndroidVersion.ANDROID17: [KernelVersion.KERNEL_6_18],
}

# Stable / Dev 固定映射到 shirkneko/SukiSU 的构建分支，Custom 使用用户输入的分支。
KSU_BRANCH_BY_VERSION = {
    KSUVersion.STABLE.value: "builtin",
    KSUVersion.DEV.value: "builtin",
}
KSU_CUSTOM_FALLBACK_BRANCH = KSU_BRANCH_BY_VERSION[KSUVersion.DEV.value]

PAGE_SIZES = ("4k", "16k")
# Kleaf --page_size 只在这些构建分支上可用
PAGE_SIZE_16K_KERNELS = ("6.1", "6.6", "6.12", "6.18")
# KPM 修补支持全部 4K 内核线（16k 页面大小自动跳过）
KPM_SUPPORTED_KERNELS = ("5.10", "5.15", "6.1", "6.6", "6.12", "6.18")


# ---------------------------------------------------------------------------
# 仓库配置
# ---------------------------------------------------------------------------

KSU_REPO_CONFIG = {
    "repo_url": "https://git.zako.shirkneko.top:20004/shirkneko/SukiSU.git",
    "branch": "builtin",
    "setup_script": "https://git.zako.shirkneko.top:20004/api/v1/repos/shirkneko/SukiSU/raw/kernel/setup.sh?ref=builtin",
}

SUSFS_REPO_CONFIG = {
    "repo_url": "https://gitlab.com/simonpunk/susfs4ksu.git",
    "default_url": "https://gitlab.com/simonpunk/susfs4ksu.git",
    "android16_url": "https://gitlab.com/simonpunk/susfs4ksu.git",
}
SUSFS_618_BRANCH = "gki-android17-6.18"
SUSFS_618_BUNDLE = Path(__file__).resolve().parent.parent / "vendor" / "susfs618" / "kernel_patches"
SUSFS_COMPAT_SCRIPTS = Path(__file__).resolve().parent.parent / "vendor" / "scripts"

SUKISU_PATCH_REPO_CONFIG = {"repo_url": "https://github.com/SukiSU-Ultra/SukiSU_patch.git"}

ANYKERNEL_CONFIG = {
    "repo_url": "https://github.com/WildPlusKernel/AnyKernel3.git",
    "branch": "gki-2.0",
}

KERNEL_PATCHES_CONFIG = {"repo_url": "https://github.com/Tools-cx-app/kernel_patches.git"}

BBG_CONFIG = {
    "repo_url": "https://github.com/vc-teahouse/Baseband-guard.git",
    "setup_script": "https://github.com/vc-teahouse/Baseband-guard/raw/main/setup.sh",
}

TOOLCHAIN_CONFIG = {
    "aosp_mirror": "https://android.googlesource.com",
    "build_tools_branch": "main-kernel-build-2024",
    "mkbootimg_branch": "main-kernel-build-2024",
}

LEGACY_FIXES = {
    "android13-5.15-below-123": {
        "url": "https://github.com/zzh20188/GKI_KernelSU_SUSFS/raw/refs/heads/legacy/fix_5.15.legacy",
        "min_sub_level": 123,
    },
    "android12-5.10-below-136": {
        "url": "https://github.com/zzh20188/GKI_KernelSU_SUSFS/raw/refs/heads/legacy/fdinfo.c.patch",
        "min_sub_level": 136,
    },
}
OP8E_PATCH_URL = "https://github.com/zzh20188/GKI_KernelSU_SUSFS/raw/refs/heads/dev/hmbird_patch.c"

# KPM 工具与 payload 默认配置（支持 CLI/workflow/env 覆盖，空 superkey + SHA-256 校验）
KPM_TOOLS_VERSION = "0.14.0"
KPM_TOOLS_URL = "https://github.com/Asu1tty/GKI_KernelSU_SUSFS/releases/download/kpimg-e00-618-20261215-r2/kptools-linux"
KPM_IMAGE_URL = "https://github.com/Asu1tty/GKI_KernelSU_SUSFS/releases/download/kpimg-e00-618-20261215-r2/kpimg"
KPM_IMAGE_SHA256 = "f0be5bb3871009c42dd9fdf2db13eba67a78f557436318950ef7ef7ad44efecc"
KPM_EXPECTED_VERSIONS = "e00"

KPM_TOOLS_URL_ENV = "KPM_TOOLS_URL"
KPM_IMAGE_URL_ENV = "KPM_IMAGE_URL"
KPM_IMAGE_SHA256_ENV = "KPM_IMAGE_SHA256"
KPM_EXPECTED_VERSIONS_ENV = "KPM_EXPECTED_VERSIONS"


def validate_kpm_source(source: str, label: str = "KPM source") -> str:
    value = source.strip()
    if value.startswith("https://"):
        parsed = urlparse(value)
        if parsed.scheme == "https" and parsed.netloc:
            return value
    elif os.path.isabs(value):
        return value
    raise ValueError(f"无效的 {label}: {source!r}. 仅支持 https:// URL 或本地绝对路径")


def normalize_kpm_version(version: str) -> str:
    value = version.strip().lower()
    if value.startswith("0x"):
        value = value[2:]
    return value


def parse_kpm_expected_versions(raw: str) -> list[str]:
    versions = [normalize_kpm_version(item) for item in raw.split(",") if item.strip()]
    if not versions:
        raise ValueError(f"无效的 kpm_expected_versions: {raw!r}. 需要逗号分隔的版本列表，例如 e00")
    return versions


# ---------------------------------------------------------------------------
# 构建配置
# ---------------------------------------------------------------------------

@dataclass
class BuildConfig:
    android_version: str
    kernel_version: str
    sub_level: str
    os_patch_level: str
    kernelsu_version: str = KSUVersion.STABLE.value
    kernelsu_branch: Optional[str] = None
    kernelsu_commit: Optional[str] = None
    susfs_commit: Optional[str] = None
    ksu_version_code: Optional[str] = None
    use_zram: bool = False
    use_kpm: bool = True
    use_susfs: bool = True
    use_avc_log_spoof: bool = True
    use_bbg: bool = False
    support_op8e: bool = False
    set_default_bbr: bool = False
    make_release: bool = True
    custom_version: Optional[str] = None
    revision: Optional[str] = None
    common_revision: Optional[str] = None
    page_size: str = "4k"
    build_id: Optional[str] = None
    kpm_tools_url: Optional[str] = None
    kpm_image_url: Optional[str] = None
    kpm_image_sha256: Optional[str] = None
    kpm_expected_versions: Optional[str] = None

    def __post_init__(self):
        if isinstance(self.common_revision, str):
            self.common_revision = self.common_revision.strip() or None
        self._validate_android_version()
        self._validate_kernel_version()
        self._validate_kernel_android_compat()
        self._validate_sub_level()
        self._validate_page_size()
        self._validate_kernelsu_version()
        self._validate_susfs_ksu_compat()
        self._validate_ksu_version_code()
        self._validate_kpm_config()
        self._set_build_id()

    def _validate_android_version(self):
        valid = [v.value for v in AndroidVersion]
        if self.android_version not in valid:
            raise ValueError(f"无效的 Android 版本: {self.android_version}. 支持: {', '.join(valid)}")

    def _validate_kernel_version(self):
        valid = [v.value for v in KernelVersion]
        if self.kernel_version not in valid:
            raise ValueError(f"无效的 Kernel 版本: {self.kernel_version}. 支持: {', '.join(valid)}")

    def _validate_kernel_android_compat(self):
        av = AndroidVersion(self.android_version)
        kv = KernelVersion(self.kernel_version)
        if kv not in ANDROID_KERNEL_MAP.get(av, []):
            raise ValueError(f"Android {self.android_version} 不支持 Kernel {self.kernel_version}")

    def _validate_sub_level(self):
        if self.sub_level != "X" and not self.sub_level.isdigit():
            raise ValueError(f"无效的 sub_level: {self.sub_level}")

    def _validate_page_size(self):
        self.page_size = (self.page_size or "4k").strip().lower()
        if self.page_size not in PAGE_SIZES:
            raise ValueError(f"无效的 page_size: {self.page_size}. 支持: {', '.join(PAGE_SIZES)}")
        if self.page_size == "16k" and self.kernel_version not in PAGE_SIZE_16K_KERNELS:
            raise ValueError(
                f"Kernel {self.kernel_version} 不支持 16k page size"
                f"（仅支持 {', '.join(PAGE_SIZE_16K_KERNELS)}）"
            )

    def _validate_kernelsu_version(self):
        valid = [v.value for v in KSUVersion]
        if self.kernelsu_version not in valid:
            raise ValueError(f"无效的 SukiSU 版本: {self.kernelsu_version}. 支持: {', '.join(valid)}")

    def _validate_susfs_ksu_compat(self):
        # shirkneko/SukiSU 的 builtin 分支同时支持 SUSFS 与无 SUSFS 的 ARM64 branch link 钩子
        if (
            not self.use_susfs
            and not self.kernelsu_commit
            and self.kernelsu_version == KSUVersion.STABLE.value
            and KSU_BRANCH_BY_VERSION[KSUVersion.STABLE.value] != KSU_BRANCH_BY_VERSION[KSUVersion.DEV.value]
        ):
            _logger.warning(
                "未启用 SUSFS 时 Stable(%s) 不含 branch link 钩子，已自动切换为 %s (%s)",
                KSU_BRANCH_BY_VERSION[KSUVersion.STABLE.value],
                KSUVersion.DEV.value,
                KSU_BRANCH_BY_VERSION[KSUVersion.DEV.value],
            )
            self.kernelsu_version = KSUVersion.DEV.value

    def _validate_ksu_version_code(self):
        if self.ksu_version_code in (None, ""):
            return
        if not str(self.ksu_version_code).isdigit():
            raise ValueError(f"无效的 ksu_version_code: {self.ksu_version_code}. 需要整数，例如 33000")
        if int(self.ksu_version_code) < 30000:
            raise ValueError(f"无效的 ksu_version_code: {self.ksu_version_code}. 需要 >= 30000")

    def _validate_kpm_config(self):
        if self.kpm_tools_url not in (None, ""):
            validate_kpm_source(self.kpm_tools_url, "kpm_tools_url")
        if self.kpm_image_url not in (None, ""):
            validate_kpm_source(self.kpm_image_url, "kpm_image_url")
        if self.kpm_expected_versions not in (None, ""):
            parse_kpm_expected_versions(self.kpm_expected_versions)
        if self.kpm_effective:
            self.resolve_kpm_tools_url()
            self.resolve_kpm_image_url()
            self.resolve_kpm_expected_versions()

    @property
    def kpm_effective(self) -> bool:
        return (
            self.use_kpm
            and self.kernel_version in KPM_SUPPORTED_KERNELS
            and self.page_size != "16k"
        )

    @property
    def avc_log_spoof_effective(self) -> bool:
        return self.use_avc_log_spoof and self.use_susfs

    def resolve_kpm_tools_url(self, env: Optional[dict] = None) -> str:
        env_map = os.environ if env is None else env
        raw = (self.kpm_tools_url or "").strip() or (env_map.get(KPM_TOOLS_URL_ENV) or "").strip() or KPM_TOOLS_URL
        return validate_kpm_source(raw, "kpm_tools_url")

    def resolve_kpm_image_url(self, env: Optional[dict] = None) -> str:
        env_map = os.environ if env is None else env
        raw = (self.kpm_image_url or "").strip() or (env_map.get(KPM_IMAGE_URL_ENV) or "").strip() or KPM_IMAGE_URL
        return validate_kpm_source(raw, "kpm_image_url")

    def resolve_kpm_image_sha256(self, env: Optional[dict] = None) -> Optional[str]:
        env_map = os.environ if env is None else env
        raw = (self.kpm_image_sha256 or "").strip() or (env_map.get(KPM_IMAGE_SHA256_ENV) or "").strip()
        if raw:
            return raw.lower()
        if self.resolve_kpm_image_url(env_map) == KPM_IMAGE_URL:
            return KPM_IMAGE_SHA256.lower()
        return None

    def resolve_kpm_expected_versions(self, env: Optional[dict] = None) -> list[str]:
        env_map = os.environ if env is None else env
        raw = (
            (self.kpm_expected_versions or "").strip()
            or (env_map.get(KPM_EXPECTED_VERSIONS_ENV) or "").strip()
            or KPM_EXPECTED_VERSIONS
        )
        return parse_kpm_expected_versions(raw)

    def _set_build_id(self):
        if self.build_id is None:
            suffix = "-16k" if self.page_size == "16k" else ""
            self.build_id = (
                f"{self.android_version}-{self.kernel_version}-"
                f"{self.sub_level}-{self.os_patch_level}{suffix}"
            )

    @property
    def config_name(self) -> str:
        base = f"{self.android_version}-{self.kernel_version}-{self.sub_level}"
        return f"{base}-16k" if self.page_size == "16k" else base

    @property
    def formatted_branch(self) -> str:
        return f"{self.android_version}-{self.kernel_version}-{self.os_patch_level}"

    @property
    def kernel_branch(self) -> str:
        return f"gki-{self.android_version}-{self.kernel_version}"

    @property
    def artifact_prefix(self) -> str:
        base = f"{self.android_version}-{self.kernel_version}.{self.sub_level}-{self.os_patch_level}"
        return f"{base}-16k" if self.page_size == "16k" else base

    @property
    def kernelsu_ref(self) -> str:
        """实际检出的 SukiSU 分支 / tag / commit。"""
        if self.kernelsu_commit:
            return self.kernelsu_commit.strip()
        if self.kernelsu_version == KSUVersion.CUSTOM.value:
            branch = (self.kernelsu_branch or "").strip()
            return branch or KSU_CUSTOM_FALLBACK_BRANCH
        return KSU_BRANCH_BY_VERSION[self.kernelsu_version]

    @property
    def ignored_kernelsu_branch(self) -> Optional[str]:
        if not self.kernelsu_branch or self.kernelsu_version == KSUVersion.CUSTOM.value:
            return None
        if self.kernelsu_branch == KSU_BRANCH_BY_VERSION.get(self.kernelsu_version):
            return None
        return self.kernelsu_branch

    def get_susfs_patch_filename(self) -> str:
        return f"50_add_susfs_in_gki-{self.android_version}-{self.kernel_version}.patch"

    def is_lts(self) -> bool:
        return self.sub_level == "X"

    def get_sub_level_int(self) -> Optional[int]:
        return None if self.sub_level == "X" else int(self.sub_level)

    def to_dict(self) -> dict:
        return {
            "android_version": self.android_version,
            "kernel_version": self.kernel_version,
            "sub_level": self.sub_level,
            "os_patch_level": self.os_patch_level,
            "page_size": self.page_size,
            "config_name": self.config_name,
            "kernelsu_version": self.kernelsu_version,
            "kernelsu_branch": self.kernelsu_branch,
            "kernelsu_ref": self.kernelsu_ref,
            "kernelsu_commit": self.kernelsu_commit,
            "susfs_commit": self.susfs_commit,
            "ksu_version_code": self.ksu_version_code,
            "use_zram": self.use_zram,
            "use_kpm": self.use_kpm,
            "kpm_effective": self.kpm_effective,
            "use_susfs": self.use_susfs,
            "use_avc_log_spoof": self.use_avc_log_spoof,
            "avc_log_spoof_effective": self.avc_log_spoof_effective,
            "use_bbg": self.use_bbg,
            "support_op8e": self.support_op8e,
            "set_default_bbr": self.set_default_bbr,
            "make_release": self.make_release,
            "custom_version": self.custom_version,
            "revision": self.revision,
            "common_revision": self.common_revision,
            "build_id": self.build_id,
            "kpm_tools_url": self.resolve_kpm_tools_url() if self.kpm_effective else None,
            "kpm_image_url": self.resolve_kpm_image_url() if self.kpm_effective else None,
            "kpm_image_sha256": self.resolve_kpm_image_sha256() if self.kpm_effective else None,
            "kpm_expected_versions": (
                ",".join(self.resolve_kpm_expected_versions()) if self.kpm_effective else None
            ),
        }


def validate_commit_hash(commit_hash: str) -> bool:
    return bool(re.match(r"^[0-9a-f]{7,40}$", commit_hash, re.IGNORECASE))
