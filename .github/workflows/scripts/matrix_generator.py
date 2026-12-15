#!/usr/bin/env python3
"""为 GitHub Actions 生成构建矩阵和发布标签输出。"""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from matrix import (  # noqa: E402
    generate_build_matrix,
    generate_classified_matrix,
    matrix_summary,
    matrix_summary_markdown,
)


def write_output(name: str, value: str) -> None:
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
        f.write(f"{name}={value}\n")


def filter_build_matrix(builds: list, only_configs: str = "") -> list:
    raw = (only_configs or "").strip()
    if not raw:
        return builds
    wanted = [item.strip() for item in raw.split(",") if item.strip()]
    if not wanted:
        return builds
    available = {b["config_name"] for b in builds}
    unknown = [name for name in wanted if name not in available]
    if unknown:
        raise ValueError(f"未知的 config_name: {', '.join(unknown)}")
    wanted_set = set(wanted)
    return [b for b in builds if b["config_name"] in wanted_set]


def save_matrix_output() -> int:
    builds = filter_build_matrix(
        generate_build_matrix(),
        os.environ.get("ONLY_CONFIGS", ""),
    )
    classified = generate_classified_matrix()
    # 每次运行使用独立 tag，避免覆盖旧产物
    release_tag = f"gki-{os.environ.get('GITHUB_RUN_ID', 'local')}-{os.environ.get('GITHUB_RUN_ATTEMPT', '1')}"

    serialized_matrix = json.dumps(builds)
    write_output("matrix", serialized_matrix)
    write_output("build_matrix", serialized_matrix)
    write_output("kernel_version", release_tag)
    write_output("classified_matrix", json.dumps(classified))
    write_output("matrix_summary", json.dumps(matrix_summary(classified)))

    md_summary = matrix_summary_markdown(classified)
    with open("matrix_summary.md", "w", encoding="utf-8") as f:
        f.write(md_summary)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(f"Total: {len(builds)} builds\n\n" + md_summary)

    print(f"Matrix generated: {len(builds)} builds")
    print(f"Release tag: {release_tag}")
    return 0


def main() -> int:
    return save_matrix_output()


if __name__ == "__main__":
    sys.exit(main())
