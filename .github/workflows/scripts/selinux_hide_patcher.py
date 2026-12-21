"""Structure-aware, fail-fast SELinux Hide patcher for SukiSU builtin + SUSFS.

Aligns the in-kernel SukiSU builtin + SUSFS selinux_hide behavior with official
tiann/KernelSU semantics across Linux 5.10 - 6.18:

1. Custom/hidden types (e.g. ksu, ksu_file, module-added types) return -EINVAL
   on /sys/fs/selinux/{context,access,create,relabel,user,member,validatetrans},
   /proc/self/attr/{current,exec,fscreate,keycreate,sockcreate},
   lsm_set_self_attr (6.8+), and setxattr("security.selinux").
2. Tracked rules on stock system contexts (e.g. system_server, dex2oat, init)
   NEVER return -EINVAL on /sys/fs/selinux/access; they return a valid 6-column
   stock AVD bitmap (preserving attribute-inherited stock permissions while
   stripping module-added AVTAB_ALLOWED bits) with avd.seqno = 1.
3. App-UID gating applies uniformly to all uid >= 10000 processes without an
   extra seccomp prerequisite, matching official KernelSU and SUSFS.
4. SUSFS SUS_TYPE_HLIST compares exact u32 type_value to eliminate hash-bucket
   collision false positives on stock types.

Every patch step is idempotent and followed by explicit post-condition
verification so upstream refactors fail fast instead of silently producing a
broken kernel.
"""
from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Optional, Tuple

_DEFAULT_LOGGER = logging.getLogger(__name__)

_PATCH_ASSET_DIR = Path(__file__).resolve().parent.parent / "patches" / "selinux_hide"
_SUSFS_AVD_RECORD_ASSET = _PATCH_ASSET_DIR / "susfs_avd_record.inc.c"

_KSU_RULE_FILTER_MARKER = "Do not turn tracked rules on stock contexts into -EINVAL"
_KSU_AVD_HELPER_MARKER = "static u32 ksu_susfs_compute_effective_allowed("


# ---------------------------------------------------------------------------
# Structure-aware C parsing helpers (comment/string-safe brace matching)
# ---------------------------------------------------------------------------


def find_matching_brace(text: str, open_brace_idx: int) -> int:
    """Return index of '}' matching text[open_brace_idx] == '{', or -1."""
    if open_brace_idx < 0 or open_brace_idx >= len(text) or text[open_brace_idx] != "{":
        return -1

    depth = 0
    i = open_brace_idx
    n = len(text)
    while i < n:
        ch = text[i]
        # Line comment
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue
        # Block comment
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end_c = text.find("*/", i + 2)
            if end_c == -1:
                return -1
            i = end_c + 2
            continue
        # String or character literal
        if ch in ('"', "'"):
            quote = ch
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def find_c_function_span(text: str, func_name: str) -> Optional[Tuple[int, int, int]]:
    """Locate a C function definition by name.

    Returns (start_of_header, open_brace_idx, close_brace_idx + 1) or None.
    Ignores forward declarations ending with ';' and matches multi-line
    signatures cleanly.
    """
    pattern = re.compile(
        rf"(?m)^[ \t]*(?:[A-Za-z_][\w\s\*]+?\s+)?\b{re.escape(func_name)}\s*\("
    )
    for match in pattern.finditer(text):
        # Walk balanced parentheses of parameter list
        i = match.end() - 1
        paren_depth = 0
        n = len(text)
        while i < n:
            ch = text[i]
            if ch == "(":
                paren_depth += 1
            elif ch == ")":
                paren_depth -= 1
                if paren_depth == 0:
                    i += 1
                    break
            i += 1
        if paren_depth != 0:
            continue
        # Skip trailing whitespace / attributes until '{' or ';'
        while i < n and text[i] in " \t\r\n":
            i += 1
        if i >= n or text[i] != "{":
            continue
        close_idx = find_matching_brace(text, i)
        if close_idx != -1:
            return (match.start(), i, close_idx + 1)
    return None


def find_c_struct_span(text: str, struct_name: str) -> Optional[Tuple[int, int, int]]:
    """Locate a C struct definition `struct <name> { ... };`."""
    pattern = re.compile(rf"\bstruct\s+{re.escape(struct_name)}\s*\{{")
    match = pattern.search(text)
    if not match:
        return None
    open_idx = match.end() - 1
    close_idx = find_matching_brace(text, open_idx)
    if close_idx == -1:
        return None
    semi = text.find(";", close_idx + 1)
    end_idx = semi + 1 if semi != -1 else close_idx + 1
    return (match.start(), open_idx, end_idx)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _write(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")


def _load_susfs_avd_record_helper() -> str:
    if not _SUSFS_AVD_RECORD_ASSET.is_file():
        raise RuntimeError(f"缺少 selinux_hide C 辅助文件: {_SUSFS_AVD_RECORD_ASSET}")
    return _SUSFS_AVD_RECORD_ASSET.read_text(encoding="utf-8").strip() + "\n"


# ---------------------------------------------------------------------------
# KernelSU (shirkneko/SukiSU builtin) patches + verification
# ---------------------------------------------------------------------------


def _patch_selinux_hide_header(path: Path, logger: logging.Logger) -> None:
    content = _read(path)
    if _KSU_RULE_FILTER_MARKER in content:
        return

    # Remove `else if (mode == KSU_HIDE_QUERY_ACCESS) { hit |= ksu_hide_rule_filter(...); }`
    # while preserving `ksu_hide_type_filter` for src/tgt/task.
    rule_branch_re = re.compile(
        r"([ \t]*if\s*\(\s*mode\s*==\s*KSU_HIDE_QUERY_TRANS\s*\)\s*\{\s*"
        r"hit\s*\|=\s*ksu_hide_type_filter\(\s*&task\s*,\s*poison\s*\);\s*"
        r"\})\s*else\s+if\s*\(\s*mode\s*==\s*KSU_HIDE_QUERY_ACCESS\s*\)\s*\{\s*"
        r"hit\s*\|=\s*ksu_hide_rule_filter\(\s*&src\s*,\s*&tgt\s*,\s*poison\s*\);\s*"
        r"\}",
        flags=re.DOTALL,
    )
    replacement = (
        r"\1\n"
        "\t/*\n"
        f"\t * {_KSU_RULE_FILTER_MARKER} on\n"
        "\t * /sys/fs/selinux/access; SUSFS susfs_spoof_avd_allowed_rcu\n"
        "\t * restores the stock 6-column AVD bitmap with added bits\n"
        "\t * cleared and seqno=1, while custom types still return -EINVAL.\n"
        "\t */"
    )
    updated, count = rule_branch_re.subn(replacement, content, count=1)
    if count:
        _write(path, updated)
        logger.info("KernelSU selinux_hide: 区分 tracked type 与 tracked rule (%s)", path)


def _patch_remove_seccomp_gates(path: Path, logger: logging.Logger) -> None:
    content = _read(path)
    seccomp_re = re.compile(
        r"(?m)^[ \t]*if\s*\(\s*!ksu_is_seccomp_enabled\(\)\s*\)\s*\n"
        r"[ \t]*(?:goto\s+\w+|return(?:\s+[^;\n]+)?);\s*\n"
    )
    updated, count = seccomp_re.subn("", content)
    if count:
        _write(path, updated)
        logger.info(
            "KernelSU selinux_hide: 移除 %d 处 seccomp 前置条件以对齐官方 uid>=10000 (%s)",
            count,
            path,
        )


def _patch_sepolicy_avd_recorder(path: Path, logger: logging.Logger) -> None:
    content = _read(path)
    changed = False

    # 1) Inject standalone C helper under CONFIG_KSU_SUSFS
    if _KSU_AVD_HELPER_MARKER not in content:
        extern_re = re.compile(
            r"(?m)(^[ \t]*extern\s+int\s+susfs_add_sus_type\s*\([^;\n]+\);\s*\n)"
        )
        helper_code = _load_susfs_avd_record_helper()
        updated, count = extern_re.subn(lambda m: m.group(1) + "\n" + helper_code, content, count=1)
        if count:
            content = updated
            changed = True
            logger.info("KernelSU selinux_hide: 注入完整 stock effective AVD 记录辅助函数 (%s)", path)

    # 2) Inside add_rule_raw(), replace unguarded susfs_add_sus_avd_allowed_by_type()
    span = find_c_function_span(content, "add_rule_raw")
    if span is not None:
        start, _, end = span
        fn_body = content[start:end]
        if "ksu_susfs_record_orig_avd(" not in fn_body:
            call_re = re.compile(
                r"(?m)^[ \t]*susfs_add_sus_avd_allowed_by_type\s*\("
                r"\s*src->value\s*,\s*tgt->value\s*,\s*cls->value\s*,\s*node->datum\.u\.data\s*\);"
            )
            replacement = (
                "\t\t// Record stock AVTAB_ALLOWED effective bitmap (including\n"
                "\t\t// attribute-inherited permissions) before mutating an allow rule.\n"
                "\t\tif (effect == AVTAB_ALLOWED) {\n"
                "#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 4, 0)\n"
                "\t\t\tksu_susfs_record_orig_avd(db, src, tgt, cls);\n"
                "#else\n"
                "\t\t\tsusfs_add_sus_avd_allowed_by_type(src->value, tgt->value, cls->value, node->datum.u.data);\n"
                "#endif\n"
                "\t\t}"
            )
            patched_body, count = call_re.subn(replacement, fn_body, count=1)
            if count:
                content = content[:start] + patched_body + content[end:]
                changed = True
                logger.info("KernelSU selinux_hide: add_rule_raw 仅对 AVTAB_ALLOWED 记录完整 stock AVD (%s)", path)

    if changed:
        _write(path, content)


def verify_kernelsu_selinux_hide(ksu_kernel_dir: Path) -> None:
    """Fail fast if any KernelSU selinux_hide invariant is not satisfied."""
    hide_h = ksu_kernel_dir / "feature/selinux_hide.h"
    if hide_h.is_file():
        text = _read(hide_h)
        if re.search(r"KSU_HIDE_QUERY_ACCESS[^}]*ksu_hide_rule_filter", text, flags=re.DOTALL):
            raise RuntimeError(
                f"selinux_hide 校验失败: {hide_h} 仍在 KSU_HIDE_QUERY_ACCESS 中调用 ksu_hide_rule_filter"
            )
        if "ksu_hide_type_filter(&src" not in text or "ksu_hide_type_filter(&tgt" not in text:
            raise RuntimeError(f"selinux_hide 校验失败: {hide_h} 缺少自定义类型过滤 ksu_hide_type_filter")

    for rel in ("feature/selinux_hide.c", "feature/selinux_hide_arm64.c"):
        p = ksu_kernel_dir / rel
        if p.is_file():
            text = _read(p)
            if re.search(r"if\s*\(\s*!ksu_is_seccomp_enabled\(\)\s*\)", text):
                raise RuntimeError(f"selinux_hide 校验失败: {p} 仍残留 ksu_is_seccomp_enabled() 绕过判断")

    sepolicy_c = ksu_kernel_dir / "selinux/sepolicy.c"
    if sepolicy_c.is_file():
        text = _read(sepolicy_c)
        if "susfs_add_sus_avd_allowed_by_type" in text:
            if _KSU_AVD_HELPER_MARKER not in text:
                raise RuntimeError(f"selinux_hide 校验失败: {sepolicy_c} 未注入 ksu_susfs_compute_effective_allowed")
            span = find_c_function_span(text, "add_rule_raw")
            if span is None or "ksu_susfs_record_orig_avd(" not in text[span[0] : span[2]]:
                raise RuntimeError(f"selinux_hide 校验失败: {sepolicy_c} add_rule_raw 未接入 ksu_susfs_record_orig_avd")


def patch_kernelsu_selinux_hide(
    ksu_kernel_dir: Path, logger: logging.Logger = _DEFAULT_LOGGER
) -> None:
    """Apply and verify all KernelSU-side selinux_hide semantic fixes."""
    if not ksu_kernel_dir.is_dir():
        return

    hide_h = ksu_kernel_dir / "feature/selinux_hide.h"
    if hide_h.is_file():
        _patch_selinux_hide_header(hide_h, logger)

    for rel in ("feature/selinux_hide.c", "feature/selinux_hide_arm64.c"):
        p = ksu_kernel_dir / rel
        if p.is_file():
            _patch_remove_seccomp_gates(p, logger)

    sepolicy_c = ksu_kernel_dir / "selinux/sepolicy.c"
    if sepolicy_c.is_file():
        _patch_sepolicy_avd_recorder(sepolicy_c, logger)

    verify_kernelsu_selinux_hide(ksu_kernel_dir)


# ---------------------------------------------------------------------------
# SUSFS kernel-tree patches + verification
# ---------------------------------------------------------------------------


def _patch_susfs_type_hlist(path: Path, logger: logging.Logger) -> None:
    content = _read(path)
    changed = False

    # 1) Add `u32 type_value;` field to struct st_susfs_sus_type_hlist
    struct_span = find_c_struct_span(content, "st_susfs_sus_type_hlist")
    if struct_span is not None:
        s_start, s_open, s_end = struct_span
        struct_body = content[s_start:s_end]
        if "type_value" not in struct_body:
            patched_struct = (
                content[s_start : s_open + 1]
                + "\n\tu32                                     type_value;"
                + content[s_open + 1 : s_end]
            )
            content = content[:s_start] + patched_struct + content[s_end:]
            changed = True

    # 2) Inside susfs_add_sus_type(): guard duplicate check & store new_entry->type_value
    add_span = find_c_function_span(content, "susfs_add_sus_type")
    if add_span is not None:
        a_start, _, a_end = add_span
        fn_body = content[a_start:a_end]
        fn_changed = False

        if "tmp_entry->type_value == type_value" not in fn_body:
            loop_re = re.compile(
                r"(hash_for_each_possible_safe\s*\(\s*SUS_TYPE_HLIST\s*,\s*tmp_entry[^)]*\)\s*\{)"
            )
            m_loop = loop_re.search(fn_body)
            if m_loop:
                l_open = m_loop.end() - 1
                l_close = find_matching_brace(fn_body, l_open)
                if l_close != -1:
                    inner = fn_body[l_open + 1 : l_close]
                    indented = "\n".join(
                        ("\t" + line if line.strip() else line) for line in inner.splitlines()
                    )
                    guarded = (
                        "\n\t\tif (tmp_entry->type_value == type_value) {"
                        + indented
                        + "\n\t\t}\n\t"
                    )
                    fn_body = fn_body[: l_open + 1] + guarded + fn_body[l_close:]
                    fn_changed = True

        if "new_entry->type_value = type_value;" not in fn_body:
            hash_add_re = re.compile(
                r"(?m)^([ \t]*)(hash_add_rcu\s*\(\s*SUS_TYPE_HLIST\s*,\s*&new_entry->node\s*,\s*type_value\s*\);)"
            )
            fn_body, n_sub = hash_add_re.subn(
                r"\1new_entry->type_value = type_value;\n\1\2", fn_body, count=1
            )
            if n_sub:
                fn_changed = True

        if fn_changed:
            content = content[:a_start] + fn_body + content[a_end:]
            changed = True

    # 3) Inside susfs_is_sus_type_rcu(): verify entry->type_value == type_value
    chk_span = find_c_function_span(content, "susfs_is_sus_type_rcu")
    if chk_span is not None:
        c_start, _, c_end = chk_span
        fn_body = content[c_start:c_end]
        if "entry->type_value == type_value" not in fn_body:
            ret_re = re.compile(
                r"(hash_for_each_possible_rcu\s*\(\s*SUS_TYPE_HLIST\s*,\s*entry[^)]*\)\s*\{\s*)"
                r"return\s+true;"
            )
            patched_body, n_sub = ret_re.subn(
                r"\1if (entry->type_value == type_value)\n\t\t\treturn true;",
                fn_body,
                count=1,
            )
            if n_sub:
                content = content[:c_start] + patched_body + content[c_end:]
                changed = True

    if changed:
        _write(path, content)
        logger.info("SUSFS selinux_hide: 修复 SUS_TYPE_HLIST 哈希桶碰撞误判 (%s)", path)


def _patch_susfs_selinuxfs_seqno(path: Path, logger: logging.Logger) -> None:
    content = _read(path)
    span = find_c_function_span(content, "susfs_sel_write_access")
    if span is None:
        return
    start, _, end = span
    fn_body = content[start:end]
    if re.search(r"\bavd\.seqno\s*=\s*1\s*;", fn_body):
        return
    call_re = re.compile(r"([ \t]*susfs_security_compute_av_user\([^;\n]+&avd\);\n)")
    patched_body, count = call_re.subn(r"\1\tavd.seqno = 1;\n", fn_body, count=1)
    if count:
        _write(path, content[:start] + patched_body + content[end:])
        logger.info("SUSFS selinux_hide: susfs_sel_write_access 固定 avd.seqno = 1 (%s)", path)


def _patch_susfs_selinux_hooks(path: Path, logger: logging.Logger) -> None:
    content = _read(path)
    changed = False

    # 1) handle_selinux_setprocattr: cover exec/fscreate/keycreate/sockcreate/current
    proc_span = find_c_function_span(content, "handle_selinux_setprocattr")
    if proc_span is not None:
        p_start, _, p_end = proc_span
        fn_body = content[p_start:p_end]
        current_only_re = re.compile(
            r"if\s*\(\s*\(?\s*likely\s*\(\s*!strcmp\(\s*name\s*,\s*\"current\"\s*\)\s*&&\s*"
            r"current_uid\(\)\.val\s*>=\s*10000\s*&&\s*"
            r"ksu_selinux_hide_running\s*\)\s*\)?\s*\)"
        )
        patched_body, n_sub = current_only_re.subn(
            "if (likely(current_uid().val >= 10000 && ksu_selinux_hide_running))",
            fn_body,
            count=1,
        )
        if n_sub:
            content = content[:p_start] + patched_body + content[p_end:]
            changed = True
            logger.info("SUSFS selinux_hide: handle_selinux_setprocattr 放开全部 procattr 属性 (%s)", path)

    # 2) selinux_inode_setxattr: route uid>=10000 through susfs_security_context_to_sid
    xattr_span = find_c_function_span(content, "selinux_inode_setxattr")
    if xattr_span is not None:
        x_start, _, x_end = xattr_span
        fn_body = content[x_start:x_end]
        if "susfs_security_context_to_sid(" not in fn_body:
            ctx_call_re = re.compile(
                r"([ \t]*)rc\s*=\s*security_context_to_sid(\([^;]*?&newsid[^;]*?\);)",
                flags=re.DOTALL,
            )
            patched_body, n_sub = ctx_call_re.subn(
                r"#ifdef CONFIG_KSU_SUSFS\n"
                r"\1if (likely(current_uid().val >= 10000 && ksu_selinux_hide_running))\n"
                r"\1\trc = susfs_security_context_to_sid\2\n"
                r"\1else\n"
                r"#endif\n"
                r"\1\trc = security_context_to_sid\2",
                fn_body,
                count=1,
            )
            if n_sub:
                content = content[:x_start] + patched_body + content[x_end:]
                changed = True
                logger.info("SUSFS selinux_hide: selinux_inode_setxattr 接入 susfs_security_context_to_sid (%s)", path)

    # 3) Linux 6.8+ selinux_setselfattr (lsm_set_self_attr syscall)
    m_decl = re.search(r"(?m)^(static\s+int\s+susfs_selinux_lsm_setattr\([^)\n]+\))", content)
    if m_decl:
        self_span = find_c_function_span(content, "selinux_setselfattr")
        if self_span is not None:
            s_start, _, s_end = self_span
            fn_body = content[s_start:s_end]
            if "susfs_selinux_lsm_setattr(" not in fn_body:
                lsm_call_re = re.compile(
                    r"([ \t]*)(return\s+|[A-Za-z_]\w*\s*=\s*)selinux_lsm_setattr(\([^;]*?\);)",
                    flags=re.DOTALL,
                )
                patched_body, n_sub = lsm_call_re.subn(
                    r"#ifdef CONFIG_KSU_SUSFS\n"
                    r"\1if (likely(current_uid().val >= 10000 && ksu_selinux_hide_running))\n"
                    r"\1\t\2susfs_selinux_lsm_setattr\3\n"
                    r"\1else\n"
                    r"#endif\n"
                    r"\1\t\2selinux_lsm_setattr\3",
                    fn_body,
                    count=1,
                )
                if n_sub:
                    proto_line = f"{m_decl.group(1)};"
                    fwd = (
                        ""
                        if proto_line in content[:s_start]
                        else f"#ifdef CONFIG_KSU_SUSFS\n{proto_line}\n#endif\n"
                    )
                    content = content[:s_start] + fwd + patched_body + content[s_end:]
                    changed = True
                    logger.info("SUSFS selinux_hide: selinux_setselfattr 接入 susfs_selinux_lsm_setattr (%s)", path)

    if changed:
        _write(path, content)


def verify_susfs_selinux_hide(common_dir: Path) -> None:
    """Fail fast if any SUSFS selinux_hide invariant is not satisfied."""
    susfs_c = common_dir / "fs/susfs.c"
    if susfs_c.is_file():
        text = _read(susfs_c)
        if find_c_struct_span(text, "st_susfs_sus_type_hlist") is not None:
            s_start, _, s_end = find_c_struct_span(text, "st_susfs_sus_type_hlist")  # type: ignore[misc]
            if "type_value" not in text[s_start:s_end]:
                raise RuntimeError(f"SUSFS selinux_hide 校验失败: {susfs_c} st_susfs_sus_type_hlist 缺少 type_value")
            chk_span = find_c_function_span(text, "susfs_is_sus_type_rcu")
            if chk_span is None or "entry->type_value == type_value" not in text[chk_span[0] : chk_span[2]]:
                raise RuntimeError(f"SUSFS selinux_hide 校验失败: {susfs_c} susfs_is_sus_type_rcu 未比对 type_value")
            add_span = find_c_function_span(text, "susfs_add_sus_type")
            if add_span is None or "new_entry->type_value = type_value;" not in text[add_span[0] : add_span[2]]:
                raise RuntimeError(f"SUSFS selinux_hide 校验失败: {susfs_c} susfs_add_sus_type 未写入 type_value")

    selinuxfs_c = common_dir / "security/selinux/selinuxfs.c"
    if selinuxfs_c.is_file():
        text = _read(selinuxfs_c)
        span = find_c_function_span(text, "susfs_sel_write_access")
        if span is not None and not re.search(r"\bavd\.seqno\s*=\s*1\s*;", text[span[0] : span[2]]):
            raise RuntimeError(f"SUSFS selinux_hide 校验失败: {selinuxfs_c} susfs_sel_write_access 未设置 avd.seqno = 1")

    hooks_c = common_dir / "security/selinux/hooks.c"
    if hooks_c.is_file():
        text = _read(hooks_c)
        proc_span = find_c_function_span(text, "handle_selinux_setprocattr")
        if proc_span is not None and '!strcmp(name, "current")' in text[proc_span[0] : proc_span[2]]:
            raise RuntimeError(f"SUSFS selinux_hide 校验失败: {hooks_c} handle_selinux_setprocattr 仍限制为 current")

        xattr_span = find_c_function_span(text, "selinux_inode_setxattr")
        if (
            xattr_span is not None
            and "susfs_security_context_to_sid(" in text
            and "susfs_security_context_to_sid(" not in text[xattr_span[0] : xattr_span[2]]
        ):
            raise RuntimeError(
                f"SUSFS selinux_hide 校验失败: {hooks_c} selinux_inode_setxattr 未接入 susfs_security_context_to_sid"
            )

        if "susfs_selinux_lsm_setattr(" in text:
            self_span = find_c_function_span(text, "selinux_setselfattr")
            if self_span is not None and "susfs_selinux_lsm_setattr(" not in text[self_span[0] : self_span[2]]:
                raise RuntimeError(
                    f"SUSFS selinux_hide 校验失败: {hooks_c} selinux_setselfattr 未接入 susfs_selinux_lsm_setattr"
                )


def patch_susfs_selinux_hide(
    common_dir: Path, logger: logging.Logger = _DEFAULT_LOGGER
) -> None:
    """Apply and verify all SUSFS-side selinux_hide semantic fixes."""
    if not common_dir.is_dir():
        return

    susfs_c = common_dir / "fs/susfs.c"
    if susfs_c.is_file():
        _patch_susfs_type_hlist(susfs_c, logger)

    selinuxfs_c = common_dir / "security/selinux/selinuxfs.c"
    if selinuxfs_c.is_file():
        _patch_susfs_selinuxfs_seqno(selinuxfs_c, logger)

    hooks_c = common_dir / "security/selinux/hooks.c"
    if hooks_c.is_file():
        _patch_susfs_selinux_hooks(hooks_c, logger)

    verify_susfs_selinux_hide(common_dir)
