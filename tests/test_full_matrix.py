import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

SCRIPTS = Path(__file__).resolve().parents[1] / '.github/workflows/scripts'
sys.path.insert(0, str(SCRIPTS))
import build
import build_summary
import matrix_generator
from config import BuildConfig, KPM_IMAGE_SHA256
from kernel_builder import KernelBuilder
from patch_compat import (
    adapt_memory_ptshare_gup,
    adapt_namespace_clone_mnt_t_flags,
    adapt_namespace_context,
    adapt_stat_vfs_getattr_error_check,
)


class FullMatrixTests(unittest.TestCase):
    def test_avc_log_spoof_feature_patch_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = BuildConfig('android13', '5.10', '198', '2024-01')
            builder = KernelBuilder(config, tmp)
            kernel_dir = builder.work_dir / 'KernelSU/kernel'
            (kernel_dir / 'feature').mkdir(parents=True)
            (kernel_dir / 'policy').mkdir()
            (kernel_dir / 'include/uapi').mkdir(parents=True)
            (builder.work_dir / 'common/fs').mkdir(parents=True)
            (kernel_dir / 'include/uapi/feature.h').write_text(
                'enum ksu_feature_id {\n'
                '    KSU_FEATURE_MOUNT_HIDE = 16,\n\n'
                '    KSU_FEATURE_MAX\n'
                '};\n')
            (kernel_dir / 'policy/feature.c').write_text(
                'static const char *const feature_names[] = {\n'
                '    [KSU_FEATURE_MOUNT_HIDE] = "mount_hide",\n'
                '};\n'
                'static DECLARE_BITMAP(forced_mask, KSU_FEATURE_MAX);\n'
                'static DECLARE_BITMAP(forced_pending, KSU_FEATURE_MAX);\n'
                'static void force_feature(void) {\n'
                '    forced_mask[0] = 1;\n'
                '    forced_pending[0] = 1;\n'
                '}\n')
            (kernel_dir / 'ksu_main.c').write_text(
                '#include "feature/mount_hide.h"\n'
                '#include "feature/mount_hide.c"\n'
                'static void init(void) {\n'
                '    ksu_mount_hide_init();\n'
                '}\n')
            (builder.work_dir / 'common/fs/susfs.c').write_text(
                'DEFINE_STATIC_KEY_FALSE(susfs_is_avc_log_spoofing_enabled);\n')

            builder.enable_avc_log_spoofing()
            builder.enable_avc_log_spoofing()
            builder.verify_avc_log_spoofing()

            feature_h = (kernel_dir / 'include/uapi/feature.h').read_text()
            self.assertEqual(1, feature_h.count('KSU_FEATURE_AVC_SPOOF = 10003'))
            feature_c = (kernel_dir / 'policy/feature.c').read_text()
            self.assertEqual(1, feature_c.count('[KSU_FEATURE_AVC_SPOOF] = "avc_spoof"'))
            ksu_main = (kernel_dir / 'ksu_main.c').read_text()
            self.assertEqual(1, ksu_main.count('ksu_avc_log_spoof_init();'))
            self.assertTrue((kernel_dir / 'feature/avc_log_spoof.c').is_file())
            self.assertTrue((kernel_dir / 'feature/avc_log_spoof.h').is_file())

            # Match builtin's unity build: extension and feature bitmaps share
            # a translation unit but must compile and retain independent state.
            unity_source = (
                '#define DECLARE_BITMAP(name, bits) unsigned long name[((bits) + 63) / 64]\n'
                + feature_h
                + 'static DECLARE_BITMAP(forced_mask, 7);\n'
                + 'static DECLARE_BITMAP(forced_pending, 7);\n'
                + feature_c
                + 'int main(void) {\n'
                + '    force_feature();\n'
                + '    return forced_mask[0] || forced_pending[0];\n'
                + '}\n'
            )
            executable = Path(tmp) / 'unity-bitmap-check'
            subprocess.run(['cc', '-x', 'c', '-std=c11', '-Werror',
                            '-o', str(executable), '-'], input=unity_source,
                           text=True, capture_output=True, check=True)
            subprocess.run([str(executable)], check=True)

    def test_avc_log_spoof_can_be_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = BuildConfig('android13', '5.10', '198', '2024-01',
                                 use_avc_log_spoof=False)
            builder = KernelBuilder(config, tmp)
            self.assertFalse((builder.work_dir / 'KernelSU').exists())
            builder.enable_avc_log_spoofing()
            builder.verify_avc_log_spoofing()
            self.assertFalse((builder.work_dir / 'KernelSU').exists())

    def test_real_packaging_outputs_can_be_collected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = BuildConfig('android13', '5.10', '198', '2024-01')
            builder = KernelBuilder(config, tmp)
            builder.anykernel_dir.mkdir()
            (builder.anykernel_dir / 'anykernel.sh').write_text('# test template\n')
            (builder.work_dir / 'Image').write_bytes(b'test kernel image')
            artifacts = builder.create_anykernel_zips()
            self.assertEqual(1, len(artifacts))
            self.assertEqual(builder.work_dir, Path(artifacts[0]).parent)
            self.assertTrue(Path(artifacts[0]).is_file())
            result = root / 'result.json'
            result.write_text(json.dumps({'total': 1, 'success': 1,
                'results': [{'artifacts': artifacts, 'config': config.to_dict()}]}))
            build_summary.collect(result, root / 'uploaded')
            with zipfile.ZipFile(root / 'uploaded' / Path(artifacts[0]).name) as archive:
                self.assertEqual(b'test kernel image', archive.read('Image'))

    def test_namespace_context_adaptation_preserves_functional_changes(self):
        source = '#include "internal.h"\n\n/* mounts */\n'
        diff = ('diff --git a/fs/namespace.c b/fs/namespace.c\n'
                '--- a/fs/namespace.c\n+++ b/fs/namespace.c\n'
                '@@ -1,4 +1,7 @@\n'
                ' #include "internal.h"\n #include <trace/hooks/blk.h>\n \n'
                '+#ifdef CONFIG_KSU_SUSFS\n+#include <linux/susfs_def.h>\n+#endif\n'
                ' /* mounts */\n')
        adapted = adapt_namespace_context(diff, source)
        self.assertEqual([s for s in diff.splitlines() if s.startswith(('+', '-'))],
                         [s for s in adapted.splitlines() if s.startswith(('+', '-'))])
        self.assertEqual(diff, adapt_namespace_context(diff, '#include <trace/hooks/blk.h>'))
        self.assertEqual(adapted, adapt_namespace_context(adapted, source))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'fs').mkdir()
            (root / 'fs/namespace.c').write_text(source)
            before = subprocess.run(['patch', '--batch', '--dry-run', '-F0', '-p1'],
                                    cwd=root, input=diff, text=True, capture_output=True)
            self.assertNotEqual(0, before.returncode)
            subprocess.run(['patch', '--batch', '-F0', '-p1'], cwd=root,
                           input=adapted, text=True, capture_output=True, check=True)
            self.assertIn('#include <linux/susfs_def.h>', (root / 'fs/namespace.c').read_text())

    def test_matrix_coverage_and_pins(self):
        matrix = matrix_generator.generate_build_matrix()
        self.assertEqual(62, len(matrix))
        ids = {(c['android'], c['kernel'], c['sub_level'], c['page_size']) for c in matrix}
        self.assertEqual(len(matrix), len(ids))
        names = {c['config_name'] for c in matrix}
        self.assertEqual(len(matrix), len(names))
        self.assertIn(('android13', '5.10', '198', '4k'), ids)
        self.assertIn(('android13', '5.10', '272', '4k'), ids)
        self.assertIn(('android13', '5.15', '223', '4k'), ids)
        self.assertIn(('android14', '6.1', '176', '16k'), ids)
        self.assertIn(('android15', '6.6', '119', '4k'), ids)
        self.assertIn(('android15', '6.6', '143', '16k'), ids)
        self.assertIn(('android16', '6.12', '90', '4k'), ids)
        self.assertIn(('android16', '6.12', '92', '16k'), ids)
        self.assertIn(('android17', '6.18', '32', '4k'), ids)
        self.assertIn(('android17', '6.18', '32', '16k'), ids)
        by_name = {c['config_name']: c for c in matrix}
        self.assertEqual('refs/tags/android13-5.10.272_r00', by_name['android13-5.10-272']['common_revision'])
        self.assertNotIn('common_revision', by_name['android13-5.15-223'])
        self.assertEqual('refs/tags/android15-6.6.119_r00', by_name['android15-6.6-119']['common_revision'])
        self.assertEqual('refs/tags/android16-6.12.90_r00', by_name['android16-6.12-90']['common_revision'])
        for cfg in matrix:
            if cfg['kernel'] == '6.18':
                self.assertEqual('', cfg['susfs_commit'])
            else:
                self.assertRegex(cfg['susfs_commit'], r'^[0-9a-f]{40}$')
        self.assertEqual(
            ['78', '90', '99', '124', '145', '157', '162', '172', '176', '176-16k', 'X'],
            [c['label'] for c in matrix if c['kernel'] == '6.1'],
        )
        # Ensure kernel sorting orders 6.6 before 6.12 before 6.18 (tuple, not float).
        kernels_seen = []
        for cfg in matrix:
            if cfg['kernel'] not in kernels_seen:
                kernels_seen.append(cfg['kernel'])
        self.assertEqual(['5.10', '5.15', '6.1', '6.6', '6.12', '6.18'], kernels_seen)

    def test_kpm_effective_and_page_size_rules(self):
        self.assertTrue(BuildConfig('android12', '5.10', '198', '2024-01', use_kpm=True).kpm_effective)
        self.assertTrue(BuildConfig('android13', '5.10', '198', '2024-01', use_kpm=True).kpm_effective)
        self.assertTrue(BuildConfig('android13', '5.15', '180', '2025-05', use_kpm=True).kpm_effective)
        self.assertTrue(BuildConfig('android14', '6.1', '176', '2026-09', use_kpm=True).kpm_effective)
        self.assertTrue(BuildConfig('android15', '6.6', '102', '2025-10', use_kpm=True).kpm_effective)
        self.assertTrue(BuildConfig('android16', '6.12', '92', '2026-09', use_kpm=True).kpm_effective)
        self.assertTrue(BuildConfig('android17', '6.18', '32', '2026-09', use_kpm=True).kpm_effective)
        # 16k automatically disables KPM across all supported 16k kernels
        self.assertFalse(BuildConfig('android14', '6.1', '176', '2026-09', page_size='16k', use_kpm=True).kpm_effective)
        self.assertFalse(BuildConfig('android15', '6.6', '102', '2025-10', page_size='16k', use_kpm=True).kpm_effective)
        self.assertFalse(BuildConfig('android16', '6.12', '92', '2026-09', page_size='16k', use_kpm=True).kpm_effective)
        self.assertFalse(BuildConfig('android17', '6.18', '32', '2026-09', page_size='16k', use_kpm=True).kpm_effective)
        # 5.10/5.15 reject 16k
        with self.assertRaises(ValueError):
            BuildConfig('android13', '5.10', '198', '2024-01', page_size='16k')
        # 16k config_name and artifact_prefix include -16k
        cfg16 = BuildConfig('android16', '6.12', '92', '2026-09', page_size='16k')
        self.assertEqual('android16-6.12-92-16k', cfg16.config_name)
        self.assertEqual('android16-6.12.92-2026-09-16k', cfg16.artifact_prefix)

    def test_archived_common_manifest_preserves_linkfiles(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = BuildConfig('android13', '5.10', '198', '2024-01')
            builder = KernelBuilder(cfg, tmp)
            manifest = builder.work_dir / '.repo/manifests/default.xml'
            manifest.parent.mkdir(parents=True)
            manifest.write_text(
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<manifest>\n'
                '  <project path="common" name="kernel/common" revision="android13-5.10-2024-01">\n'
                '    <linkfile src="." dest=".source_date_epoch_dir" />\n'
                '  </project>\n'
                '</manifest>\n'
            )
            with patch.object(builder, '_resolve_common_revision', return_value='deprecated/android13-5.10-2024-01'):
                rev = builder._pin_archived_common_branch('android13-5.10-2024-01')
            self.assertEqual('deprecated/android13-5.10-2024-01', rev)
            override = (builder.work_dir / '.repo/local_manifests/common-revision.xml').read_text()
            self.assertIn('revision="deprecated/android13-5.10-2024-01"', override)
            self.assertIn('.source_date_epoch_dir', override)
            self.assertNotIn('.bazelignore', override)

    def test_summary_includes_failures_cancelled_and_missing(self):
        matrix = matrix_generator.generate_build_matrix()[:4]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for cfg, status in zip(matrix, ['success', 'failure', 'cancelled']):
                name = cfg['config_name']
                (root / f'{name}.status').write_text(f'{name}:outcome={status}\n')
            with contextlib.redirect_stdout(io.StringIO()):
                counts = build_summary.summarize(root, root / 'summary.md', matrix, {})
            self.assertEqual(dict(success=1, failure=1, cancelled=1, missing=1), counts)
            self.assertIn('Total: 4', (root / 'summary.md').read_text())

    def test_collect_rejects_missing_outputs_and_empty_packages(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / 'android13-5.10.198-2024-01-AnyKernel3.zip'
            result = root / 'result.json'
            data = {'total': 1, 'success': 1, 'results': [{'artifacts': [str(archive)],
                    'config': {'android_version': 'android13', 'kernel_version': '5.10', 'sub_level': '198'}}]}
            result.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                build_summary.collect(result, root / 'output')
            with zipfile.ZipFile(archive, 'w') as zf:
                zf.writestr('anykernel.sh', 'test')
            with self.assertRaises(ValueError):
                build_summary.collect(result, root / 'output')
            with zipfile.ZipFile(archive, 'w') as zf:
                zf.writestr('Image', b'test kernel')
            build_summary.collect(result, root / 'output')
            self.assertTrue((root / 'output' / archive.name).exists())
            self.assertTrue((root / 'output' / 'build-info-android13-5.10-198.json').exists())

    def test_kpm_config_validation_and_env_precedence(self):
        cfg = BuildConfig('android13', '5.10', '198', '2024-01')
        self.assertEqual(['e00'], cfg.resolve_kpm_expected_versions({}))
        self.assertEqual(
            ['e00', 'd09'],
            cfg.resolve_kpm_expected_versions({'KPM_EXPECTED_VERSIONS': '0xe00, d09'}),
        )
        self.assertEqual(
            'https://example.com/kpimg',
            cfg.resolve_kpm_image_url({'KPM_IMAGE_URL': 'https://example.com/kpimg'}),
        )
        # Default URL pins default SHA-256; overriding URL clears default SHA-256 unless explicitly provided
        self.assertEqual(KPM_IMAGE_SHA256, cfg.resolve_kpm_image_sha256({}))
        self.assertIsNone(cfg.resolve_kpm_image_sha256({'KPM_IMAGE_URL': 'https://example.com/kpimg'}))
        explicit = BuildConfig(
            'android13', '5.10', '198', '2024-01',
            kpm_image_url='/abs/path/kpimg',
            kpm_image_sha256='ABCDEF',
            kpm_expected_versions='0xe00',
        )
        self.assertEqual('/abs/path/kpimg', explicit.resolve_kpm_image_url({'KPM_IMAGE_URL': 'https://ignored'}))
        self.assertEqual('abcdef', explicit.resolve_kpm_image_sha256({'KPM_IMAGE_SHA256': '1234'}))
        self.assertEqual(['e00'], explicit.resolve_kpm_expected_versions({}))
        with self.assertRaises(ValueError):
            BuildConfig('android13', '5.10', '198', '2024-01', kpm_image_url='http://insecure.example/kpimg')
        with self.assertRaises(ValueError):
            BuildConfig('android13', '5.10', '198', '2024-01', kpm_tools_url='relative/kptools')

    def test_patch_kpm_image_handles_show_secrets_and_sha256(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_kpimg = root / 'src_kpimg'
            kpimg_data = b'KP1158' + b'\x00' * 70000
            fake_kpimg.write_bytes(kpimg_data)
            good_sha = hashlib.sha256(kpimg_data).hexdigest()

            fake_kptools = root / 'src_kptools'
            fake_kptools.write_text(
                '#!/bin/sh\n'
                'if [ "$1" = "-p" ]; then\n'
                '  cp Image oImage\n'
                '  exit 0\n'
                'fi\n'
                'if [ "$1" = "-l" ] && [ "$2" = "--show-secrets" ]; then\n'
                '  printf "[kernel]\\npatched=true\\n[kpimg]\\nversion=0xe00\\nsuperkey=\\n"\n'
                '  exit 0\n'
                'fi\n'
                'if [ "$1" = "-l" ]; then\n'
                '  printf "[kernel]\\npatched=true\\n[kpimg]\\nversion=0xe00\\nsuperkey=<redacted>\\n"\n'
                '  exit 0\n'
                'fi\n'
                'exit 2\n'
            )
            fake_kptools.chmod(0o755)

            cfg = BuildConfig(
                'android13', '5.10', '198', '2024-01',
                kpm_tools_url=str(fake_kptools),
                kpm_image_url=str(fake_kpimg),
                kpm_image_sha256=good_sha,
                kpm_expected_versions='e00',
            )
            builder = KernelBuilder(cfg, str(root / 'ws'))
            dist = builder.work_dir / 'out/android13-5.10/dist'
            common = builder.work_dir / 'out/android13-5.10/common'
            dist.mkdir(parents=True)
            common.mkdir(parents=True)
            (common / '.config').write_text('CONFIG_KPM=y\n')
            (dist / 'Image').write_bytes(b'raw-image')

            orig_run = builder._run_cmd
            def stub_run(cmd, cwd=None, check=True, capture_output=False, **kwargs):
                if cmd.startswith('lz4 '):
                    (dist / 'Image.lz4').write_bytes(b'lz4-image')
                    return subprocess.CompletedProcess(cmd, 0, '', '')
                return orig_run(cmd, cwd=cwd, check=check, capture_output=capture_output, **kwargs)

            with patch.object(builder, '_run_cmd', side_effect=stub_run):
                builder.patch_kpm_image()
            self.assertTrue((dist / 'Image.lz4').is_file())
            self.assertEqual(good_sha, builder.kpimg_sha256_actual)
            self.assertEqual('0xe00', builder.kpimg_version_actual)

            # Wrong SHA-256 must fail before patching
            bad_cfg = BuildConfig(
                'android13', '5.10', '198', '2024-01',
                kpm_tools_url=str(fake_kptools),
                kpm_image_url=str(fake_kpimg),
                kpm_image_sha256='0' * 64,
            )
            bad_builder = KernelBuilder(bad_cfg, str(root / 'ws'))
            with self.assertRaisesRegex(RuntimeError, 'SHA-256'):
                bad_builder.patch_kpm_image()

            # Non-empty superkey must be rejected
            fake_kptools.write_text(
                '#!/bin/sh\n'
                'if [ "$1" = "-p" ]; then cp Image oImage; exit 0; fi\n'
                'printf "[kernel]\\npatched=true\\n[kpimg]\\nversion=0xe00\\nsuperkey=123\\n"\n'
            )
            fake_kptools.chmod(0o755)
            with self.assertRaisesRegex(RuntimeError, 'superkey'):
                builder.patch_kpm_image()

            # Bazel 6.18 output directory may be read-only (0555)
            fake_kptools.write_text(
                '#!/bin/sh\n'
                'if [ "$1" = "-p" ]; then cp Image oImage; exit 0; fi\n'
                'printf "[kernel]\\npatched=true\\n[kpimg]\\nversion=0xe00\\nsuperkey=\\n"\n'
            )
            fake_kptools.chmod(0o755)
            cfg618 = BuildConfig(
                'android17', '6.18', '32', '2026-09',
                kpm_tools_url=str(fake_kptools),
                kpm_image_url=str(fake_kpimg),
                kpm_image_sha256=good_sha,
                kpm_expected_versions='e00',
            )
            builder618 = KernelBuilder(cfg618, str(root / 'ws618'))
            bazel_dir = builder618.work_dir / 'bazel-bin/common/kernel_aarch64'
            cfg_dir = builder618.work_dir / 'bazel-bin/common/kernel_aarch64_config/out_dir'
            bazel_dir.mkdir(parents=True)
            cfg_dir.mkdir(parents=True)
            (cfg_dir / '.config').write_text('CONFIG_KPM=y\n')
            (bazel_dir / 'Image').write_bytes(b'raw-618-image')
            bazel_dir.chmod(0o555)
            orig_run618 = builder618._run_cmd
            def stub_run618(cmd, cwd=None, check=True, capture_output=False, **kwargs):
                if cmd.startswith('lz4 '):
                    (bazel_dir / 'Image.lz4').write_bytes(b'lz4-618')
                    return subprocess.CompletedProcess(cmd, 0, '', '')
                return orig_run618(cmd, cwd=cwd, check=check, capture_output=capture_output, **kwargs)
            try:
                with patch.object(builder618, '_run_cmd', side_effect=stub_run618):
                    builder618.patch_kpm_image()
                self.assertTrue((bazel_dir / 'Image.lz4').is_file())
                self.assertEqual('0xe00', builder618.kpimg_version_actual)
            finally:
                bazel_dir.chmod(0o755)

    def test_from_env_parses_kpm_avc_and_page_size(self):
        env = {
            'ANDROID_VERSION': 'android16',
            'KERNEL_VERSION': '6.12',
            'SUB_LEVEL': '92',
            'OS_PATCH_LEVEL': '2026-09',
            'PAGE_SIZE': '16k',
            'KSU_COMMIT': '1cfa57340590971cba7521ed536da8ebbedc5f0a',
            'KSU_VERSION_CODE': '41150',
            'USE_KPM': 'true',
            'INPUT_KPM_IMAGE_URL': 'https://example.com/kpimg',
            'INPUT_KPM_IMAGE_SHA256': 'deadbeef',
            'INPUT_KPM_EXPECTED_VERSIONS': 'e00',
            'USE_AVC_LOG_SPOOF': 'true',
        }
        with patch.dict(os.environ, env, clear=False):
            args = build.parse_args(['--from-env', '--dry-run'])
            cfg = build.create_build_config(args)
        self.assertEqual('android16-6.12-92-16k', cfg.config_name)
        self.assertEqual('41150', cfg.ksu_version_code)
        self.assertFalse(cfg.kpm_effective)
        self.assertTrue(cfg.avc_log_spoof_effective)
        self.assertEqual('68f62fae75ada3959f816841a3c64299383521ed', cfg.susfs_commit)

    def test_workflows_wire_kpm_inputs(self):
        workflows_dir = Path(__file__).resolve().parents[1] / '.github/workflows'
        for name in ('build-kernels.yml', 'kernel-build.yml'):
            workflow = (workflows_dir / name).read_text()
            for input_name, env_name in [
                ('kpm_tools_url', 'INPUT_KPM_TOOLS_URL'),
                ('kpm_image_url', 'INPUT_KPM_IMAGE_URL'),
                ('kpm_image_sha256', 'INPUT_KPM_IMAGE_SHA256'),
                ('kpm_expected_versions', 'INPUT_KPM_EXPECTED_VERSIONS'),
            ]:
                self.assertIn(f'      {input_name}:', workflow, f'{name} missing {input_name}')
                self.assertIn(f'{env_name}: ${{{{ inputs.{input_name} }}}}', workflow, f'{name} missing {env_name}')

    def test_avc_log_spoof_init_is_marked_init(self):
        src = (
            Path(__file__).resolve().parents[1]
            / '.github/workflows/patches/avc_log_spoofing/avc_log_spoof.c'
        ).read_text()
        self.assertIn('#include <linux/init.h>', src)
        self.assertEqual(2, src.count('void __init ksu_avc_log_spoof_init(void)'))
        self.assertNotIn('\nvoid ksu_avc_log_spoof_init(void)', src)

    def test_lsm_hook_6_8_compat_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = BuildConfig('android16', '6.12', '92', '2026-09')
            builder = KernelBuilder(cfg, tmp)
            lsm_hook = builder.work_dir / 'KernelSU/kernel/hook/lsm_hook.c'
            lsm_hook.parent.mkdir(parents=True)
            lsm_hook.write_text(
                'void __init ksu_lsm_hook_init(void)\n'
                '{\n'
                '#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)\n'
                '    security_add_hooks(ksu_hooks, ARRAY_SIZE(ksu_hooks), "ksu");\n'
                '#else\n'
                '    security_add_hooks(ksu_hooks, ARRAY_SIZE(ksu_hooks));\n'
                '#endif\n'
                '}\n'
            )
            builder._fix_kernelsu_newer_kernels()
            builder._fix_kernelsu_newer_kernels()
            patched = lsm_hook.read_text()
            self.assertEqual(1, patched.count('static const struct lsm_id ksu_lsmid'))
            self.assertIn('security_add_hooks(ksu_hooks, ARRAY_SIZE(ksu_hooks), &ksu_lsmid);', patched)

    def test_stat_and_memory_lts_patch_adaptations(self):
        stat_src = (
            '\terror = vfs_getattr(&path, stat, request_mask, flags);\n'
            '\tif (error)\n'
            '\t\tgoto out_path;\n'
            '\tstat->mnt_id = real_mount(path.mnt)->mnt_id;\n'
            '\tstat->result_mask |= STATX_MNT_ID;\n'
        )
        stat_diff = (
            'diff --git a/fs/stat.c b/fs/stat.c\n'
            '--- a/fs/stat.c\n+++ b/fs/stat.c\n'
            '@@ -1,3 +1,6 @@\n'
            ' \terror = vfs_getattr(&path, stat, request_mask, flags);\n'
            '+#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n'
            '+\t/* susfs hook */\n'
            '+#endif\n'
            ' \tstat->mnt_id = real_mount(path.mnt)->mnt_id;\n'
            ' \tstat->result_mask |= STATX_MNT_ID;\n'
        )
        adapted_stat = adapt_stat_vfs_getattr_error_check(stat_diff, stat_src)
        self.assertEqual(adapted_stat, adapt_stat_vfs_getattr_error_check(adapted_stat, stat_src))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'fs').mkdir()
            (root / 'fs/stat.c').write_text(stat_src)
            subprocess.run(['patch', '--batch', '-F0', '-p1'], cwd=root,
                           input=adapted_stat, text=True, capture_output=True, check=True)
            result = (root / 'fs/stat.c').read_text()
            self.assertIn('goto out_path;', result)
            self.assertIn('/* susfs hook */', result)

        mem_src = (
            '\tstruct vm_area_struct *vma = NULL;\n'
            '\tstruct page *page = ptshare_get_user_page_vma_remote(mm, addr,\n'
            '\t\t\t\t\tgup_flags, &vma);\n'
        )
        mem_diff = (
            'diff --git a/mm/memory.c b/mm/memory.c\n'
            '--- a/mm/memory.c\n+++ b/mm/memory.c\n'
            '@@ -1,3 +1,8 @@\n'
            ' \tstruct vm_area_struct *vma = NULL;\n'
            '+#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n'
            '+\tstruct page *page = get_user_page_vma_remote(mm, addr,\n'
            '+\t\t\t\t\tgup_flags, &vma);\n'
            '+#else\n'
            ' \tstruct page *page = get_user_page_vma_remote(mm, addr,\n'
            ' \t\t\t\t\tgup_flags, &vma);\n'
            '+#endif\n'
        )
        adapted_mem = adapt_memory_ptshare_gup(mem_diff, mem_src)
        self.assertEqual(adapted_mem, adapt_memory_ptshare_gup(adapted_mem, mem_src))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'mm').mkdir()
            (root / 'mm/memory.c').write_text(mem_src)
            subprocess.run(['patch', '--batch', '-F0', '-p1'], cwd=root,
                           input=adapted_mem, text=True, capture_output=True, check=True)
            self.assertIn('ptshare_get_user_page_vma_remote(', (root / 'mm/memory.c').read_text())

        ns_src = (
            '\tmnt->mnt.mnt_flags = READ_ONCE(old->mnt.mnt_flags) &\n'
            '\t\t\t     ~MNT_INTERNAL_FLAGS;\n'
            '\tmnt->mnt_t_flags = old->mnt_t_flags & T_UNBINDABLE;\n'
            '\n'
            '\tif (flag & (CL_SLAVE | CL_PRIVATE))\n'
        )
        ns_diff = (
            'diff --git a/fs/namespace.c b/fs/namespace.c\n'
            '--- a/fs/namespace.c\n+++ b/fs/namespace.c\n'
            '@@ -1,4 +1,9 @@\n'
            ' \tmnt->mnt.mnt_flags = READ_ONCE(old->mnt.mnt_flags) &\n'
            ' \t\t\t     ~MNT_INTERNAL_FLAGS;\n'
            ' \n'
            '+#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n'
            '+\tif (unlikely(is_mnt_ksu_unshared))\n'
            '+\t\tmnt->mnt.mnt_flags |= VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT;\n'
            '+#endif\n'
            '+\n'
            ' \tif (flag & (CL_SLAVE | CL_PRIVATE))\n'
        )
        adapted_ns = adapt_namespace_clone_mnt_t_flags(ns_diff, ns_src)
        self.assertEqual(adapted_ns, adapt_namespace_clone_mnt_t_flags(adapted_ns, ns_src))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'fs').mkdir()
            (root / 'fs/namespace.c').write_text(ns_src)
            subprocess.run(['patch', '--batch', '-F0', '-p1'], cwd=root,
                           input=adapted_ns, text=True, capture_output=True, check=True)
            patched_ns = (root / 'fs/namespace.c').read_text()
            self.assertIn('mnt->mnt_t_flags = old->mnt_t_flags & T_UNBINDABLE;', patched_ns)
            self.assertIn('VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT', patched_ns)

    def test_only_configs_filter(self):
        builds = matrix_generator.generate_build_matrix()
        subset = matrix_generator.filter_build_matrix(builds, 'android13-5.10-198, android16-6.12-92-16k')
        self.assertEqual(['android13-5.10-198', 'android16-6.12-92-16k'], [b['config_name'] for b in subset])
        with self.assertRaises(ValueError):
            matrix_generator.filter_build_matrix(builds, 'android99-9.9-1')

    def test_explicit_common_revision_overrides_manifest_and_from_env(self):
        env = {
            'ANDROID_VERSION': 'android15',
            'KERNEL_VERSION': '6.6',
            'SUB_LEVEL': '119',
            'OS_PATCH_LEVEL': '2026-01',
            'COMMON_REVISION': 'refs/tags/android15-6.6.119_r00',
        }
        with patch.dict(os.environ, env, clear=False):
            args = build.parse_args(['--from-env', '--dry-run'])
            cfg = build.create_build_config(args)
        self.assertEqual('refs/tags/android15-6.6.119_r00', cfg.common_revision)
        self.assertEqual('refs/tags/android15-6.6.119_r00', cfg.to_dict()['common_revision'])

        with tempfile.TemporaryDirectory() as tmp:
            builder = KernelBuilder(cfg, tmp)
            manifest = builder.work_dir / '.repo/manifests/default.xml'
            manifest.parent.mkdir(parents=True)
            manifest.write_text(
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<manifest>\n'
                '  <project path="common" name="kernel/common" revision="android15-6.6-2026-01">\n'
                '    <linkfile src="." dest=".source_date_epoch_dir" />\n'
                '  </project>\n'
                '</manifest>\n'
            )
            with patch.object(builder, '_resolve_common_revision', side_effect=AssertionError('should not resolve')):
                rev = builder._pin_archived_common_branch('android15-6.6-2026-01')
            self.assertEqual('refs/tags/android15-6.6.119_r00', rev)
            override = (builder.work_dir / '.repo/local_manifests/common-revision.xml').read_text()
            self.assertIn('revision="refs/tags/android15-6.6.119_r00"', override)
            self.assertIn('.source_date_epoch_dir', override)

    def test_shirkneko_sukisu_native_avc_susfs_and_version_compat(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = BuildConfig('android15', '6.6', '119', '2026-01', ksu_version_code='33000')
            builder = KernelBuilder(cfg, tmp)
            kdir = builder.work_dir / 'KernelSU/kernel'
            for sub in ('feature', 'policy', 'include/uapi', 'core', 'supercall', 'manager', 'kbuild-config'):
                (kdir / sub).mkdir(parents=True)
            (builder.work_dir / 'common/arch/arm64/configs').mkdir(parents=True)
            defconfig = builder.work_dir / 'common/arch/arm64/configs/gki_defconfig'
            defconfig.write_text('# base\n')
            (kdir / 'Kconfig').write_text('config KSU_SUSFS_INLINE_HOOK\n\tbool\n')

            (kdir / 'include/uapi/feature.h').write_text('enum { KSU_FEATURE_AVC_SPOOF = 10003, KSU_FEATURE_MAX };\n')
            (kdir / 'policy/feature.c').write_text('[KSU_FEATURE_AVC_SPOOF] = "avc_spoof",\n')
            (kdir / 'core/unity.h').write_text('#include "feature/avc_spoof.c"\n')
            (kdir / 'feature/avc_spoof.c').write_text('static bool ksu_avc_spoof_enabled = true;\n')
            (kdir / 'kbuild-config/version.mk').write_text(
                'VERSION_BASE   := 30000\n'
                'VERSION_OFFSET := 996\n'
                'LOCAL_COUNT     := $(git_commit_count)\n'
                'KSU_VERSION     := $(if $(LOCAL_COUNT),$(shell expr $(VERSION_BASE) + $(LOCAL_COUNT) + $(VERSION_OFFSET)),$(VERSION_BASE))\n'
            )
            (kdir / 'kbuild-config/cflags.mk').write_text('CFLAGS_core/init.o += -g0 -fno-unwind-tables\n')
            (kdir / 'supercall/supercall.c').write_text(
                '\t\tcase CMD_SUSFS_SET_SUS_PATH_UID_FILTER:\n'
                '\t\t\tsusfs_set_sus_path_uid_filter(arg);\n'
                '\t\t\treturn 0;\n'
            )
            (kdir / 'manager/pkg_observer.c').write_text(
                '#if defined(CONFIG_KSU_SUSFS_SUS_PATH) && defined(CMD_SUSFS_SET_SUS_PATH_UID_FILTER)\n'
                '\t// Renew the sus path uid bitmap filter after packages.list changed\n'
                '\tsusfs_parse_sus_path_app_strings();\n'
                '#endif\n'
                '#if defined(CONFIG_KSU_SUSFS_SUS_PATH) \n'
                '\t// Renew the sus path uid bitmap filter after packages.list changed\n'
                '\tsusfs_parse_sus_path_app_strings();\n'
                '#endif\n'
            )

            # Native AVC spoof, 6.6 SUS_PATH=y & ENABLE_LOG=y, version.mk pinning, SUSFS guards
            builder.pin_ksu_version()
            self.assertIn('LOCAL_COUNT     := 2004', (kdir / 'kbuild-config/version.mk').read_text())
            builder.enable_avc_log_spoofing()
            builder.verify_avc_log_spoofing()
            builder.configure_kernel()
            cfg_text = defconfig.read_text()
            self.assertIn('CONFIG_KSU_SUSFS_SUS_PATH=y\n', cfg_text)
            self.assertIn('CONFIG_KSU_SUSFS_ENABLE_LOG=y\n', cfg_text)
            self.assertIn('CONFIG_KPM=y\n', cfg_text)

            builder._fix_kernelsu_newer_kernels()
            builder._fix_kernelsu_newer_kernels()
            sc_text = (kdir / 'supercall/supercall.c').read_text()
            self.assertEqual(1, sc_text.count('#ifdef CMD_SUSFS_SET_SUS_PATH_UID_FILTER'))
            pkg_text = (kdir / 'manager/pkg_observer.c').read_text()
            self.assertEqual(2, pkg_text.count('defined(CONFIG_KSU_SUSFS_SUS_PATH) && defined(CMD_SUSFS_SET_SUS_PATH_UID_FILTER)'))

            # 6.18 must strip -g0 in kbuild-config/cflags.mk, and must NOT drop static from selinux_hide.c without legacy downstream header
            (kdir / 'feature/selinux_hide.c').write_text('static bool ksu_selinux_hide_enabled __read_mostly = true;\n')
            cfg618 = BuildConfig('android17', '6.18', '32', '2026-09')
            builder618 = KernelBuilder(cfg618, tmp)
            builder618._fix_kernelsu_newer_kernels(builder.work_dir / 'KernelSU')
            self.assertIn('CFLAGS_core/init.o += -g -fno-unwind-tables', (kdir / 'kbuild-config/cflags.mk').read_text())
            self.assertIn('static bool ksu_selinux_hide_enabled __read_mostly = true;', (kdir / 'feature/selinux_hide.c').read_text())

            # Workflows must not pin legacy 1cfa5734 / 41150 by default
            workflows_dir = Path(__file__).resolve().parents[1] / '.github/workflows'
            for name in ('build-kernels.yml', 'kernel-build.yml'):
                wf = (workflows_dir / name).read_text()
                self.assertNotIn("default: '1cfa57340590971cba7521ed536da8ebbedc5f0a'", wf)
                self.assertNotIn("default: '41150'", wf)

    def test_618_susfs_nd_flags_no_collision_and_module_protected_fix(self):
        susfs_def = (
            Path(__file__).resolve().parents[1]
            / '.github/workflows/vendor/susfs618/kernel_patches/include/linux/susfs_def.h'
        ).read_text()
        # 6.18 uses BIT(25) (0x2000000) for LOOKUP_NO_MAGICLINKS; ND_FLAGS_LOOKUP_LAST must use BIT(30)
        self.assertNotIn('#define ND_FLAGS_LOOKUP_LAST 0x2000000', susfs_def)
        self.assertIn('#define ND_FLAGS_LOOKUP_LAST 0x40000000', susfs_def)

        with tempfile.TemporaryDirectory() as tmp:
            cfg618 = BuildConfig('android17', '6.18', '32', '2026-09')
            builder618 = KernelBuilder(cfg618, tmp)
            mod_main = builder618.work_dir / 'common/kernel/module/main.c'
            mod_main.parent.mkdir(parents=True)
            mod_main.write_text(
                '#ifdef CONFIG_MODULE_SIG\n'
                '\tif (fsa.is_protected && !mod->sig_ok) {\n'
                '\t\tpr_warn("%s: Cannot use protected symbol %s\\n", mod->name, name);\n'
                '\t\tfsa.sym = ERR_PTR(-EACCES);\n'
                '\t\tgoto getname;\n'
                '\t}\n'
                '#endif\n'
            )
            builder618._fix_module_protected_symbols()
            builder618._fix_module_protected_symbols()
            patched = mod_main.read_text()
            self.assertEqual(1, patched.count('if (is_module_sig_enforced() && fsa.is_protected && !mod->sig_ok) {'))

            # Non-6.18 builds must not touch module/main.c
            cfg612 = BuildConfig('android16', '6.12', '90', '2026-09')
            builder612 = KernelBuilder(cfg612, tmp)
            mod_main_612 = builder612.work_dir / 'common/kernel/module/main.c'
            mod_main_612.parent.mkdir(parents=True)
            orig_612 = '#ifdef CONFIG_MODULE_SIG\n\tif (fsa.is_protected && !mod->sig_ok) {\n#endif\n'
            mod_main_612.write_text(orig_612)
            builder612._fix_module_protected_symbols()
            self.assertEqual(orig_612, mod_main_612.read_text())

            # Legacy hook/lsm_hook.c also reserves a slot in lsm_count.h on 6.12/6.18
            lsm_count = builder612.work_dir / 'common/include/linux/lsm_count.h'
            lsm_count.parent.mkdir(parents=True)
            lsm_count.write_text(
                '#define __COUNT_LSMS(skipped_arg, args...) COUNT_ARGS(args...)\n'
                '#define MAX_LSM_COUNT \\\n'
                '\tCOUNT_LSMS( \\\n'
                '\t\tCAPABILITIES_ENABLED \\\n'
                '\t\tIPE_ENABLED)\n'
            )
            lsm_hook = builder612.work_dir / 'KernelSU/kernel/hook/lsm_hook.c'
            lsm_hook.parent.mkdir(parents=True)
            lsm_hook.write_text(
                '#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)\n'
                '    security_add_hooks(ksu_hooks, ARRAY_SIZE(ksu_hooks), "ksu");\n'
                '#endif\n'
            )
            builder612._fix_kernelsu_newer_kernels()
            builder612._fix_kernelsu_newer_kernels()
            lsm_text = lsm_count.read_text()
            self.assertEqual(1, lsm_text.count('#define KSU_LSM_ENABLED 1,'))
            self.assertIn('\t\tKSU_LSM_ENABLED)', lsm_text)

    def test_selinux_hide_semantics_and_susfs_fixes(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = BuildConfig('android14', '6.1', '145', '2025-09')
            builder = KernelBuilder(cfg, tmp)
            kdir = builder.work_dir / 'KernelSU/kernel'
            (kdir / 'feature').mkdir(parents=True)
            (kdir / 'selinux').mkdir(parents=True)

            hide_h = kdir / 'feature/selinux_hide.h'
            hide_h.write_text(
                '\thit = ksu_hide_type_filter(&src, poison);\n'
                '\thit |= ksu_hide_type_filter(&tgt, poison);\n'
                '\n'
                '\tif (mode == KSU_HIDE_QUERY_TRANS) {\n'
                '\t\thit |= ksu_hide_type_filter(&task, poison);\n'
                '\t} else if (mode == KSU_HIDE_QUERY_ACCESS) {\n'
                '\t\thit |= ksu_hide_rule_filter(&src, &tgt, poison);\n'
                '\t}\n'
                '\treturn hit;\n'
            )

            sepolicy_c = kdir / 'selinux/sepolicy.c'
            sepolicy_c.write_text(
                '#define KSU_SUPPORT_ADD_TYPE\n\n'
                '#ifdef CONFIG_KSU_SUSFS\n'
                'extern int susfs_add_sus_avd_allowed_by_type(u32 s_type, u32 t_type, u32 c_type, u32 orig_avd_allowed);\n'
                'extern int susfs_add_sus_type(const char *secctx, u32 type_value);\n'
                '#endif // CONFIG_KSU_SUSFS\n'
                'static bool add_rule_raw(void) {\n'
                '#ifdef CONFIG_KSU_SUSFS\n'
                '\t\t// track the allowed bits before inversion, SUSFS evades avc log\n'
                '\t\t// spoofing based on this per type/class bitmap\n'
                '\t\tsusfs_add_sus_avd_allowed_by_type(src->value, tgt->value, cls->value, node->datum.u.data);\n'
                '#endif // CONFIG_KSU_SUSFS\n'
                '}\n'
            )

            builder._fix_kernelsu_newer_kernels()
            builder._fix_kernelsu_newer_kernels()

            hide_text = hide_h.read_text()
            self.assertIn('ksu_hide_type_filter(&src, poison);', hide_text)
            self.assertIn('ksu_hide_type_filter(&tgt, poison);', hide_text)
            self.assertIn('ksu_hide_type_filter(&task, poison);', hide_text)
            self.assertNotIn('ksu_hide_rule_filter(&src, &tgt, poison)', hide_text)

            sep_text = sepolicy_c.read_text()
            self.assertEqual(1, sep_text.count('static u32 ksu_susfs_compute_effective_allowed'))
            self.assertEqual(1, sep_text.count('if (effect == AVTAB_ALLOWED) {'))
            self.assertIn('ksu_susfs_record_orig_avd(db, src, tgt, cls);', sep_text)

            common_dir = builder.work_dir / 'common'
            susfs_c = common_dir / 'fs/susfs.c'
            susfs_c.parent.mkdir(parents=True)
            susfs_c.write_text(
                'struct st_susfs_sus_type_hlist {\n'
                '\tstruct hlist_node                       node;\n'
                '};\n'
                '\n'
                'int susfs_add_sus_type(const char *secctx, u32 type_value) {\n'
                '\tstruct st_susfs_sus_type_hlist *new_entry, *tmp_entry;\n'
                '\tstruct hlist_node *tmp_hlist_node;\n'
                '\tint err = 0;\n'
                '\n'
                '\tmutex_lock(&susfs_mutex_lock_sus_type);\n'
                '\thash_for_each_possible_safe(SUS_TYPE_HLIST, tmp_entry, tmp_hlist_node, node, type_value) {\n'
                '\t\tSUSFS_LOGE("secctx \'%s\', type_value \'%u\', was added before already\\n",\n'
                '\t\t\tsecctx, type_value);\n'
                '\t\terr = -EINVAL;\n'
                '\t\tgoto unlock;\n'
                '\t}\n'
                '\n'
                '\tnew_entry = kzalloc(sizeof(struct st_susfs_sus_type_hlist), GFP_KERNEL);\n'
                '\tif (!new_entry) {\n'
                '\t\terr = -ENOMEM;\n'
                '\t\tgoto unlock;\n'
                '\t}\n'
                '\n'
                '\thash_add_rcu(SUS_TYPE_HLIST, &new_entry->node, type_value);\n'
                '\tSUSFS_LOGI("secctx \'%s\', type \'%u\', has been added to SUS_TYPE_HLIST\\n",\n'
                '\t\t\t\t\tsecctx, type_value);\n'
                'unlock:\n'
                '\tmutex_unlock(&susfs_mutex_lock_sus_type);\n'
                '\treturn err;\n'
                '}\n'
                '\n'
                'bool susfs_is_sus_type_rcu(u32 type_value) {\n'
                '\tstruct st_susfs_sus_type_hlist *entry = NULL;\n'
                '\n'
                '\thash_for_each_possible_rcu(SUS_TYPE_HLIST, entry, node, type_value) {\n'
                '\t\treturn true;\n'
                '\t}\n'
                '\treturn false;\n'
                '}\n'
            )

            selinuxfs_c = common_dir / 'security/selinux/selinuxfs.c'
            selinuxfs_c.parent.mkdir(parents=True)
            selinuxfs_c.write_text(
                'static ssize_t susfs_sel_write_access(struct file *file, char *buf, size_t size)\n'
                '{\n'
                '\tsusfs_security_compute_av_user(state, ssid, tsid, tclass, &avd);\n'
                '\n'
                '\tlength = scnprintf(buf, SIMPLE_TRANSACTION_LIMIT, "%x", avd.allowed);\n'
                '\treturn length;\n'
                '}\n'
            )

            builder._fix_susfs_selinux_hide(common_dir)
            builder._fix_susfs_selinux_hide(common_dir)

            susfs_text = susfs_c.read_text()
            self.assertIn('if (entry->type_value == type_value)', susfs_text)
            self.assertIn('new_entry->type_value = type_value;', susfs_text)
            selinuxfs_text = selinuxfs_c.read_text()
            self.assertEqual(1, selinuxfs_text.count('\tavd.seqno = 1;\n'))

            # Also verify >= 6.6 signature (no state arg)
            selinuxfs_c.write_text(
                'static ssize_t susfs_sel_write_access(struct file *file, char *buf, size_t size)\n'
                '{\n'
                '\tsusfs_security_compute_av_user(ssid, tsid, tclass, &avd);\n'
                '\treturn 0;\n'
                '}\n'
            )
            builder._fix_susfs_selinux_hide(common_dir)
            builder._fix_susfs_selinux_hide(common_dir)
            self.assertEqual(1, selinuxfs_c.read_text().count('\tavd.seqno = 1;\n'))

            # Verify selinux_hide.c drops seccomp gating (aligned with official KernelSU uid>=10000)
            hide_c = kdir / 'feature/selinux_hide.c'
            hide_c.write_text(
                '\tif (!ksu_is_seccomp_enabled())\n\t\tgoto skip_destroy;\n'
                '\tif (!ksu_is_seccomp_enabled())\n\t\treturn ret;\n'
                '\tif (!ksu_is_seccomp_enabled())\n\t\tgoto orig_page;\n'
                '\tif (!ksu_is_seccomp_enabled())\n\t\treturn 0;\n'
            )
            builder._fix_kernelsu_newer_kernels()
            builder._fix_kernelsu_newer_kernels()
            self.assertNotIn('ksu_is_seccomp_enabled', hide_c.read_text())

            # Verify hooks.c patches: all procattr attrs, inode_setxattr, and 6.8+ setselfattr
            hooks_c = common_dir / 'security/selinux/hooks.c'
            hooks_c.write_text(
                'static int selinux_inode_setxattr(struct dentry *dentry, const char *name,\n'
                '\t\t\t\t  const void *value, size_t size, int flags)\n'
                '{\n'
                '\trc = security_context_to_sid(&selinux_state, value, size, &newsid,\n'
                '\t\t\t\t     GFP_KERNEL);\n'
                '\treturn rc;\n'
                '}\n'
                'static int selinux_setselfattr(unsigned int attr, struct lsm_ctx *ctx,\n'
                '\t\t\t       u32 size, u32 flags)\n'
                '{\n'
                '\tint rc;\n'
                '\n'
                '\trc = selinux_lsm_setattr(attr, ctx->ctx, ctx->ctx_len);\n'
                '\tif (rc > 0)\n'
                '\t\treturn 0;\n'
                '\treturn rc;\n'
                '}\n'
                'static int susfs_selinux_lsm_setattr(u64 attr, void *value, size_t size)\n'
                '{\n'
                '\treturn 0;\n'
                '}\n'
                'static int handle_selinux_setprocattr(const char *name, void *value, size_t size)\n'
                '{\n'
                '\tif ((likely(!strcmp(name, "current") &&\n'
                '\t\t\t\tcurrent_uid().val >= 10000 &&\n'
                '\t\t\t\tksu_selinux_hide_running)))\n'
                '\t\treturn susfs_selinux_setprocattr(name, value, size);\n'
                '\treturn selinux_setprocattr(name, value, size);\n'
                '}\n'
            )
            builder._fix_susfs_selinux_hide(common_dir)
            builder._fix_susfs_selinux_hide(common_dir)
            hooks_text = hooks_c.read_text()
            self.assertNotIn('!strcmp(name, "current")', hooks_text)
            self.assertIn('if (likely(current_uid().val >= 10000 && ksu_selinux_hide_running))', hooks_text)
            self.assertEqual(1, hooks_text.count('rc = susfs_security_context_to_sid(&selinux_state, value, size, &newsid,'))
            self.assertEqual(1, hooks_text.count('static int susfs_selinux_lsm_setattr(u64 attr, void *value, size_t size);'))
            self.assertEqual(1, hooks_text.count('rc = susfs_selinux_lsm_setattr(attr, ctx->ctx, ctx->ctx_len);'))

    def test_618_lts_resolve_btfids_fatal_warnings_in_makefile_btf(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = BuildConfig('android17', '6.18', 'X', 'lts')
            builder = KernelBuilder(cfg, tmp)
            scripts_dir = builder.work_dir / 'common/scripts'
            scripts_dir.mkdir(parents=True)

            btf_mk = scripts_dir / 'Makefile.btf'
            btf_mk.write_text(
                'resolve-btfids-flags-y :=\n'
                'resolve-btfids-flags-$(CONFIG_WERROR) += --fatal_warnings\n'
                'resolve-btfids-flags-$(if $(KBUILD_EXTMOD),y) += --distill_base\n'
                'export RESOLVE_BTFIDS_FLAGS := $(resolve-btfids-flags-y)\n'
            )

            builder._fix_resolve_btfids_fatal_warnings()
            builder._fix_resolve_btfids_fatal_warnings()

            text = btf_mk.read_text()
            self.assertIn('# resolve-btfids-flags-$(CONFIG_WERROR) += --fatal_warnings', text)
            self.assertNotIn('\nresolve-btfids-flags-$(CONFIG_WERROR) += --fatal_warnings', text)
            self.assertEqual(1, text.count('# disabled for SUSFS/KSU duplicate BTF type warnings'))


if __name__ == '__main__':
    unittest.main()
