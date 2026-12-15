"""Narrow adaptations for known upstream SUSFS patch context differences."""
import re


def adapt_namespace_context(patch: str, namespace_source: str) -> str:
    # The pinned 5.15/6.1 patches were generated with this unrelated include.
    # Most release branches lack it. Remove only the unchanged context line;
    # all SUSFS additions/deletions must remain intact.
    context = ' #include <trace/hooks/blk.h>\n'
    if '#include <trace/hooks/blk.h>' in namespace_source:
        return patch
    sections = re.split(r'(?=^diff --git )', patch, flags=re.MULTILINE)
    for i, section in enumerate(sections):
        if not section.startswith('diff --git a/fs/namespace.c b/fs/namespace.c\n'):
            continue
        hunks = re.split(r'(?=^@@ )', section, flags=re.MULTILINE)
        for j, hunk in enumerate(hunks):
            if context not in hunk:
                continue
            if hunk.count(context) != 1:
                raise ValueError('Unexpected repeated blk.h context in namespace patch')
            header, body = hunk.split('\n', 1)
            match = re.fullmatch(r'@@ -(\d+),(\d+) \+(\d+),(\d+) @@(.*)', header)
            if not match:
                raise ValueError(f'Unexpected namespace patch header: {header}')
            old_start, old_count, new_start, new_count, suffix = match.groups()
            header = (f'@@ -{old_start},{int(old_count) - 1} '
                      f'+{new_start},{int(new_count) - 1} @@{suffix}')
            hunks[j] = header + '\n' + body.replace(context, '', 1)
        sections[i] = ''.join(hunks)
    return ''.join(sections)


def adapt_namespace_clone_mnt_t_flags(patch: str, namespace_source: str) -> str:
    # Late android17-6.18-lts added `mnt->mnt_t_flags = old->mnt_t_flags & T_UNBINDABLE;`
    # right after `mnt->mnt.mnt_flags = READ_ONCE(...) & ~MNT_INTERNAL_FLAGS;` in clone_mnt().
    # Preserve the upstream line as unchanged context and keep all SUSFS additions intact.
    src_pattern = (
        '\tmnt->mnt.mnt_flags = READ_ONCE(old->mnt.mnt_flags) &\n'
        '\t\t\t     ~MNT_INTERNAL_FLAGS;\n'
        '\tmnt->mnt_t_flags = old->mnt_t_flags & T_UNBINDABLE;\n'
    )
    if src_pattern not in namespace_source:
        return patch

    anchor = ' \t\t\t     ~MNT_INTERNAL_FLAGS;\n'
    inserted = ' \tmnt->mnt_t_flags = old->mnt_t_flags & T_UNBINDABLE;\n'
    sections = re.split(r'(?=^diff --git )', patch, flags=re.MULTILINE)
    for i, section in enumerate(sections):
        if not section.startswith('diff --git a/fs/namespace.c b/fs/namespace.c\n'):
            continue
        hunks = re.split(r'(?=^@@ )', section, flags=re.MULTILINE)
        for j, hunk in enumerate(hunks):
            if anchor not in hunk or 'VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT' not in hunk:
                continue
            if anchor + inserted in hunk:
                continue
            if hunk.count(anchor) != 1:
                raise ValueError('Unexpected repeated ~MNT_INTERNAL_FLAGS context in fs/namespace.c patch')
            header, body = hunk.split('\n', 1)
            match = re.fullmatch(r'@@ -(\d+),(\d+) \+(\d+),(\d+) @@(.*)', header)
            if not match:
                raise ValueError(f'Unexpected fs/namespace.c patch header: {header}')
            old_start, old_count, new_start, new_count, suffix = match.groups()
            header = (f'@@ -{old_start},{int(old_count) + 1} '
                      f'+{new_start},{int(new_count) + 1} @@{suffix}')
            hunks[j] = header + '\n' + body.replace(anchor, anchor + inserted, 1)
        sections[i] = ''.join(hunks)
    return ''.join(sections)


def adapt_stat_vfs_getattr_error_check(patch: str, stat_source: str) -> str:
    # Late 5.10/5.15 LTS branches added `if (error) goto out_path;` right after
    # `error = vfs_getattr(...)` in vfs_statx(). Preserve both the upstream
    # error check and all SUSFS STATX_SUS_KSTAT additions as unchanged context.
    src_pattern = (
        '\terror = vfs_getattr(&path, stat, request_mask, flags);\n'
        '\tif (error)\n'
        '\t\tgoto out_path;\n'
        '\tstat->mnt_id = real_mount(path.mnt)->mnt_id;\n'
    )
    if src_pattern not in stat_source:
        return patch

    anchor = ' \terror = vfs_getattr(&path, stat, request_mask, flags);\n'
    inserted = ' \tif (error)\n \t\tgoto out_path;\n'
    sections = re.split(r'(?=^diff --git )', patch, flags=re.MULTILINE)
    for i, section in enumerate(sections):
        if not section.startswith('diff --git a/fs/stat.c b/fs/stat.c\n'):
            continue
        hunks = re.split(r'(?=^@@ )', section, flags=re.MULTILINE)
        for j, hunk in enumerate(hunks):
            if anchor not in hunk or 'stat->mnt_id = real_mount(path.mnt)->mnt_id;' not in hunk:
                continue
            if anchor + inserted in hunk:
                continue
            if hunk.count(anchor) != 1:
                raise ValueError('Unexpected repeated vfs_getattr context in fs/stat.c patch')
            header, body = hunk.split('\n', 1)
            match = re.fullmatch(r'@@ -(\d+),(\d+) \+(\d+),(\d+) @@(.*)', header)
            if not match:
                raise ValueError(f'Unexpected fs/stat.c patch header: {header}')
            old_start, old_count, new_start, new_count, suffix = match.groups()
            header = (f'@@ -{old_start},{int(old_count) + 2} '
                      f'+{new_start},{int(new_count) + 2} @@{suffix}')
            hunks[j] = header + '\n' + body.replace(anchor, anchor + inserted, 1)
        sections[i] = ''.join(hunks)
    return ''.join(sections)


def adapt_memory_ptshare_gup(patch: str, memory_source: str) -> str:
    # Late android17-6.18-lts renamed get_user_page_vma_remote() to
    # ptshare_get_user_page_vma_remote() inside __access_remote_vm().
    if (
        'ptshare_get_user_page_vma_remote(' not in memory_source
        or 'struct page *page = get_user_page_vma_remote(' in memory_source
    ):
        return patch
    sections = re.split(r'(?=^diff --git )', patch, flags=re.MULTILINE)
    for i, section in enumerate(sections):
        if not section.startswith('diff --git a/mm/memory.c b/mm/memory.c\n'):
            continue
        if 'ptshare_get_user_page_vma_remote(' in section:
            continue
        sections[i] = section.replace(
            'get_user_page_vma_remote(',
            'ptshare_get_user_page_vma_remote(',
        )
    return ''.join(sections)
