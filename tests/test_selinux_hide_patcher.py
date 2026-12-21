import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / ".github/workflows/scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

from selinux_hide_patcher import (  # noqa: E402
    _SUSFS_AVD_RECORD_ASSET,
    find_c_function_span,
    find_c_struct_span,
    find_matching_brace,
    patch_kernelsu_selinux_hide,
    patch_susfs_selinux_hide,
    verify_kernelsu_selinux_hide,
    verify_susfs_selinux_hide,
)


class SelinuxHidePatcherTests(unittest.TestCase):
    def test_c_brace_and_function_parser_handles_comments_and_strings(self):
        src = (
            "static int target_fn(int a, const char *b);\n"
            "static int target_fn(int a,\n"
            "                     const char *b)\n"
            "{\n"
            "    /* comment with } and { */\n"
            "    const char *s = \"string with } brace\";\n"
            "    // line comment with }\n"
            "    if (a) { return 1; }\n"
            "    return s[0];\n"
            "}\n"
        )
        span = find_c_function_span(src, "target_fn")
        self.assertIsNotNone(span)
        start, open_idx, end = span
        self.assertEqual("static int target_fn(int a,", src[start : start + 27])
        self.assertEqual("{", src[open_idx])
        self.assertEqual("}", src[end - 1])
        self.assertEqual(end - 1, find_matching_brace(src, open_idx))

        struct_src = "struct foo_s {\n\tint x; /* } */\n};\n"
        s_span = find_c_struct_span(struct_src, "foo_s")
        self.assertIsNotNone(s_span)
        self.assertEqual(struct_src.strip(), struct_src[s_span[0] : s_span[2]])

    def test_kernelsu_patch_is_idempotent_and_resilient(self):
        with tempfile.TemporaryDirectory() as tmp:
            kdir = Path(tmp)
            (kdir / "feature").mkdir()
            (kdir / "selinux").mkdir()

            hide_h = kdir / "feature/selinux_hide.h"
            hide_h.write_text(
                "\thit = ksu_hide_type_filter(&src, poison);\n"
                "\thit |= ksu_hide_type_filter(&tgt, poison);\n"
                "\tif (mode == KSU_HIDE_QUERY_TRANS) {\n"
                "\t\thit |= ksu_hide_type_filter(&task, poison);\n"
                "\t} else if (mode == KSU_HIDE_QUERY_ACCESS) {\n"
                "\t\thit |= ksu_hide_rule_filter(&src, &tgt, poison);\n"
                "\t}\n"
            )
            hide_c = kdir / "feature/selinux_hide.c"
            hide_c.write_text(
                "static void f(void) {\n"
                "\tif (!ksu_is_seccomp_enabled())\n"
                "\t\tgoto skip_destroy;\n"
                "\tif (!ksu_is_seccomp_enabled())\n"
                "\t\treturn ret;\n"
                "}\n"
            )
            sepolicy_c = kdir / "selinux/sepolicy.c"
            sepolicy_c.write_text(
                "#ifdef CONFIG_KSU_SUSFS\n"
                "extern int susfs_add_sus_avd_allowed_by_type(u32 s_type, u32 t_type, u32 c_type, u32 orig_avd_allowed);\n"
                "extern int susfs_add_sus_type(const char *secctx, u32 type_value);\n"
                "#endif\n"
                "static bool add_rule_raw(struct policydb *db) {\n"
                "\t\tsusfs_add_sus_avd_allowed_by_type(src->value, tgt->value, cls->value, node->datum.u.data);\n"
                "\treturn true;\n"
                "}\n"
            )

            patch_kernelsu_selinux_hide(kdir)
            first_h = hide_h.read_text()
            first_c = hide_c.read_text()
            first_s = sepolicy_c.read_text()

            # Second pass must be a byte-identical no-op
            patch_kernelsu_selinux_hide(kdir)
            self.assertEqual(first_h, hide_h.read_text())
            self.assertEqual(first_c, hide_c.read_text())
            self.assertEqual(first_s, sepolicy_c.read_text())

            self.assertNotIn("ksu_hide_rule_filter", first_h)
            self.assertNotIn("ksu_is_seccomp_enabled", first_c)
            self.assertIn("ksu_susfs_record_orig_avd(db, src, tgt, cls);", first_s)

    def test_kernelsu_verify_fails_fast_on_unpatched_or_drifted_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            kdir = Path(tmp)
            (kdir / "feature").mkdir()
            (kdir / "feature/selinux_hide.h").write_text(
                "if (mode == KSU_HIDE_QUERY_ACCESS) { hit |= ksu_hide_rule_filter(&src, &tgt, poison); }\n"
            )
            with self.assertRaises(RuntimeError):
                verify_kernelsu_selinux_hide(kdir)

    def test_susfs_patch_is_idempotent_and_fails_fast_on_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            common = Path(tmp)
            (common / "fs").mkdir()
            (common / "security/selinux").mkdir(parents=True)

            susfs_c = common / "fs/susfs.c"
            susfs_c.write_text(
                "struct st_susfs_sus_type_hlist {\n"
                "\tstruct hlist_node node;\n"
                "};\n"
                "int susfs_add_sus_type(const char *secctx, u32 type_value) {\n"
                "\thash_for_each_possible_safe(SUS_TYPE_HLIST, tmp_entry, tmp_hlist_node, node, type_value) {\n"
                "\t\terr = -EINVAL;\n"
                "\t\tgoto unlock;\n"
                "\t}\n"
                "\thash_add_rcu(SUS_TYPE_HLIST, &new_entry->node, type_value);\n"
                "unlock:\n"
                "\treturn err;\n"
                "}\n"
                "bool susfs_is_sus_type_rcu(u32 type_value) {\n"
                "\thash_for_each_possible_rcu(SUS_TYPE_HLIST, entry, node, type_value) {\n"
                "\t\treturn true;\n"
                "\t}\n"
                "\treturn false;\n"
                "}\n"
            )
            selinuxfs_c = common / "security/selinux/selinuxfs.c"
            selinuxfs_c.write_text(
                "static ssize_t susfs_sel_write_access(struct file *file, char *buf, size_t size)\n"
                "{\n"
                "\tsusfs_security_compute_av_user(ssid, tsid, tclass, &avd);\n"
                "\treturn 0;\n"
                "}\n"
            )
            hooks_c = common / "security/selinux/hooks.c"
            hooks_c.write_text(
                "static int selinux_inode_setxattr(struct dentry *dentry, const char *name,\n"
                "\t\t\t\t  const void *value, size_t size, int flags)\n"
                "{\n"
                "\trc = security_context_to_sid(value, size, &newsid, GFP_KERNEL);\n"
                "\treturn rc;\n"
                "}\n"
                "static int selinux_setselfattr(unsigned int attr, void *ctx, u32 size, u32 flags)\n"
                "{\n"
                "\treturn selinux_lsm_setattr(attr, value, size);\n"
                "}\n"
                "static int susfs_selinux_lsm_setattr(u64 attr, void *value, size_t size)\n"
                "{\n"
                "\treturn 0;\n"
                "}\n"
                "static int handle_selinux_setprocattr(const char *name, void *value, size_t size)\n"
                "{\n"
                "\tif ((likely(!strcmp(name, \"current\") &&\n"
                "\t\t\t\tcurrent_uid().val >= 10000 &&\n"
                "\t\t\t\tksu_selinux_hide_running)))\n"
                "\t\treturn susfs_selinux_setprocattr(name, value, size);\n"
                "\treturn selinux_setprocattr(name, value, size);\n"
                "}\n"
            )

            patch_susfs_selinux_hide(common)
            snap = (susfs_c.read_text(), selinuxfs_c.read_text(), hooks_c.read_text())
            patch_susfs_selinux_hide(common)
            self.assertEqual(snap, (susfs_c.read_text(), selinuxfs_c.read_text(), hooks_c.read_text()))

            # Corrupt hooks.c to ensure verify_susfs_selinux_hide fails fast
            hooks_c.write_text(
                "static int handle_selinux_setprocattr(const char *name, void *value, size_t size)\n"
                "{\n"
                "\tif (!strcmp(name, \"current\")) return 0;\n"
                "}\n"
            )
            with self.assertRaises(RuntimeError):
                verify_susfs_selinux_hide(common)

    def test_c_helper_compiles_cleanly_and_computes_stock_avd_with_attributes(self):
        cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
        if not cc:
            self.skipTest("No host C compiler available")

        harness = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint16_t u16;
typedef uint32_t u32;
#define KERNEL_VERSION(a, b, c) (((a) << 16) + ((b) << 8) + (c))
#define LINUX_VERSION_CODE KERNEL_VERSION(6, 1, 145)
#define AVTAB_ALLOWED 0x0001

struct ebitmap { uint64_t bits; };
struct ebitmap_node { int unused; };
static bool ebitmap_get_bit(const struct ebitmap *e, unsigned int bit) {
    return bit < 64 && ((e->bits >> bit) & 1ULL) != 0;
}
#define ebitmap_for_each_positive_bit(e, node, bit) \
    for ((node) = NULL, (void)(node), (bit) = 0; (bit) < 64; (bit)++) \
        if (ebitmap_get_bit((e), (bit)))

struct type_datum { u32 value; unsigned char attribute; };
struct class_datum { u32 value; };
struct avtab_key { u16 source_type, target_type, target_class, specified; };
struct avtab_datum { struct { u32 data; } u; };
struct avtab_node { struct avtab_key key; struct avtab_datum datum; };
struct avtab { struct avtab_node nodes[16]; int count; };
struct policydb {
    struct { u32 nprim; } p_types;
    struct ebitmap *type_attr_map_array;
    struct type_datum **type_val_to_struct;
    struct avtab te_avtab;
};

static struct avtab_node *avtab_search_node(struct avtab *a, struct avtab_key *k) {
    for (int i = 0; i < a->count; i++) {
        struct avtab_key *nk = &a->nodes[i].key;
        if (nk->source_type == k->source_type && nk->target_type == k->target_type &&
            nk->target_class == k->target_class && nk->specified == k->specified)
            return &a->nodes[i];
    }
    return NULL;
}

static int g_rcu_depth = 0;
static void rcu_read_lock(void) { g_rcu_depth++; }
static void rcu_read_unlock(void) { assert(g_rcu_depth > 0); g_rcu_depth--; }

static bool susfs_is_sus_type_rcu(u32 type_value) {
    assert(g_rcu_depth > 0);
    return type_value == 4; /* type 4 = custom ksu type */
}

struct recorded { u32 s, t, c, allowed; };
static struct recorded g_rec[16];
static int g_rec_cnt = 0;

static int susfs_add_sus_avd_allowed_by_type(u32 s, u32 t, u32 c, u32 orig) {
    /* Must NEVER sleep/acquire mutex under rcu_read_lock */
    assert(g_rcu_depth == 0);
    for (int i = 0; i < g_rec_cnt; i++) {
        if (g_rec[i].s == s && g_rec[i].t == t && g_rec[i].c == c)
            return 0; /* first-write-wins */
    }
    g_rec[g_rec_cnt++] = (struct recorded){s, t, c, orig};
    return 0;
}

#include "susfs_avd_record.inc.c"

int main(void) {
    /* Types: 1=domain(attr), 2=system_server(concrete, in domain),
     *        3=target_file(concrete), 4=ksu(custom, in domain) */
    struct type_datum t1 = {1, 1}, t2 = {2, 0}, t3 = {3, 0}, t4 = {4, 0};
    struct type_datum *val2struct[4] = {&t1, &t2, &t3, &t4};
    struct ebitmap map[4] = {
        {1ULL << 0},                 /* domain: {1} */
        {(1ULL << 0) | (1ULL << 1)}, /* system_server: {1, 2} */
        {1ULL << 2},                 /* target_file: {3} */
        {(1ULL << 0) | (1ULL << 3)}, /* ksu: {1, 4} */
    };
    struct policydb db = {0};
    db.p_types.nprim = 4;
    db.type_attr_map_array = map;
    db.type_val_to_struct = val2struct;
    /* Stock policy: domain -> target_file has 0x05; system_server -> target_file has 0x10 */
    db.te_avtab.nodes[0] = (struct avtab_node){{1, 3, 6, AVTAB_ALLOWED}, {{0x05}}};
    db.te_avtab.nodes[1] = (struct avtab_node){{2, 3, 6, AVTAB_ALLOWED}, {{0x10}}};
    db.te_avtab.count = 2;

    struct class_datum cls = {6};

    /* 1. Concrete pair inherits domain's 0x05 + direct 0x10 = 0x15 */
    ksu_susfs_record_orig_avd(&db, &t2, &t3, &cls);
    assert(g_rec_cnt == 1);
    assert(g_rec[0].s == 2 && g_rec[0].t == 3 && g_rec[0].c == 6 && g_rec[0].allowed == 0x15);

    /* 2. Custom type (t4=ksu) is skipped */
    ksu_susfs_record_orig_avd(&db, &t4, &t3, &cls);
    assert(g_rec_cnt == 1);

    /* 3. Single-sided attribute expansion (domain -> target_file) expands to concrete non-custom types */
    g_rec_cnt = 0;
    ksu_susfs_record_orig_avd(&db, &t1, &t3, &cls);
    assert(g_rec_cnt == 1);
    assert(g_rec[0].s == 2 && g_rec[0].t == 3 && g_rec[0].allowed == 0x15);

    /* 4. Defensive NULL safety */
    ksu_susfs_record_orig_avd(NULL, &t2, &t3, &cls);
    ksu_susfs_record_orig_avd(&db, NULL, &t3, &cls);
    assert(g_rcu_depth == 0);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            src_file = Path(tmp) / "harness.c"
            bin_file = Path(tmp) / "harness"
            src_file.write_text(harness, encoding="utf-8")
            subprocess.run(
                [
                    cc,
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-I",
                    str(_SUSFS_AVD_RECORD_ASSET.parent),
                    str(src_file),
                    "-o",
                    str(bin_file),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            subprocess.run([str(bin_file)], check=True)


if __name__ == "__main__":
    unittest.main()
