"""构建矩阵的唯一来源。

矩阵数据存放在 config/matrix.json，各系列默认 SUSFS 固定提交存放在
config/susfs-pins.json（6.18 使用仓库内置移植，不依赖 git commit）。
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"
MATRIX_PATH = CONFIG_DIR / "matrix.json"
SUSFS_PINS_PATH = CONFIG_DIR / "susfs-pins.json"


def load_matrix(path: Optional[str] = None) -> dict:
    with open(path or MATRIX_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def load_susfs_pins(path: Optional[str] = None) -> dict:
    pin_path = Path(path) if path else SUSFS_PINS_PATH
    if not pin_path.is_file():
        return {}
    with open(pin_path, "r", encoding="utf-8") as f:
        return json.load(f)


def _split_key(key: str) -> tuple:
    android, kernel = key.split("-", 1)
    return android, kernel


def _android_order(android: str) -> int:
    return int(android.replace("android", ""))


def _kernel_order(kernel: str) -> tuple[int, ...]:
    return tuple(int(part) for part in kernel.split("."))


def _sub_level_order(sub_level: str) -> tuple[int, int]:
    # X（LTS）排在数字版本之后
    return (1, 0) if sub_level == "X" else (0, int(sub_level))


def _page_size_order(page_size: str) -> int:
    return 1 if page_size == "16k" else 0


def _sub_level_label(cfg: dict) -> str:
    label = str(cfg["sub_level"])
    if cfg.get("page_size") == "16k":
        label += "(16k)"
    return label


def generate_build_matrix(
    matrix: Optional[dict] = None,
    pins: Optional[dict] = None,
) -> list:
    """生成扁平矩阵，供 workflow 的 strategy.matrix 使用。"""
    matrix = matrix if matrix is not None else load_matrix()
    pins = pins if pins is not None else load_susfs_pins()
    builds = []
    for key, configs in matrix.items():
        android, kernel = _split_key(key)
        pin = pins.get(key, "")
        for cfg in configs:
            page_size = cfg.get("page_size", "4k")
            label = f"{cfg['sub_level']}-16k" if page_size == "16k" else cfg["sub_level"]
            build = {
                "android": android,
                "kernel": kernel,
                "sub_level": cfg["sub_level"],
                "os_patch": cfg["os_patch_level"],
                "page_size": page_size,
                "label": label,
                "config_name": f"{android}-{kernel}-{label}",
                "susfs_commit": pin,
            }
            if cfg.get("revision"):
                build["revision"] = cfg["revision"]
            if cfg.get("common_revision"):
                build["common_revision"] = cfg["common_revision"]
            builds.append(build)

    builds.sort(key=lambda x: (
        _android_order(x["android"]),
        _kernel_order(x["kernel"]),
        _sub_level_order(x["sub_level"]),
        _page_size_order(x["page_size"]),
    ))
    return builds


def generate_classified_matrix(matrix: Optional[dict] = None) -> dict:
    """生成 android -> kernel -> configs 的分类矩阵。"""
    matrix = matrix if matrix is not None else load_matrix()
    classified: dict = {}
    for key, configs in matrix.items():
        android, kernel = _split_key(key)
        classified.setdefault(android, {}).setdefault(kernel, []).extend(configs)

    sorted_classified: dict = {}
    for android in sorted(classified, key=_android_order):
        sorted_classified[android] = {}
        for kernel in sorted(classified[android], key=_kernel_order):
            sorted_classified[android][kernel] = sorted(
                classified[android][kernel],
                key=lambda x: (
                    _sub_level_order(x["sub_level"]),
                    _page_size_order(x.get("page_size", "4k")),
                ),
            )
    return sorted_classified


def matrix_summary(classified: Optional[dict] = None) -> list:
    """一行一个 android-kernel 组合的摘要。"""
    classified = classified if classified is not None else generate_classified_matrix()
    summary = []
    for android, kernels in classified.items():
        for kernel, configs in kernels.items():
            sub_levels = [_sub_level_label(c) for c in configs]
            summary.append(f"{android}-{kernel}: {', '.join(sub_levels)}")
    return summary


def matrix_summary_markdown(classified: Optional[dict] = None) -> str:
    classified = classified if classified is not None else generate_classified_matrix()
    lines = ["### 构建矩阵摘要", ""]
    for android, kernels in classified.items():
        lines.append(f"**{android.upper()}**")
        lines.append("")
        for kernel, configs in kernels.items():
            sub_levels = ", ".join(_sub_level_label(c) for c in configs)
            lines.append(f"- {kernel}: {sub_levels}")
        lines.append("")
    return "\n".join(lines)
