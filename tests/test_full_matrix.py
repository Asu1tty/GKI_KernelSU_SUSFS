import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
import zipfile

SCRIPTS = Path(__file__).resolve().parents[1] / '.github/workflows/scripts'
sys.path.insert(0, str(SCRIPTS))
# Matrix and summary checks are offline; do not fetch an upstream version label.
with patch.dict(sys.modules, {'config': types.SimpleNamespace(KERNEL_VERSION='test')}):
    import matrix_generator
import build_summary
from patch_compat import adapt_namespace_context
with patch('urllib.request.urlopen', side_effect=OSError('offline test')):
    from config import BuildConfig
    from kernel_builder import KernelBuilder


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
        previous_cwd = Path.cwd()
        try:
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
        finally:
            os.chdir(previous_cwd)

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
        self.assertEqual(20, len(matrix))
        ids = {(c['android'], c['kernel'], c['sub_level']) for c in matrix}
        self.assertEqual(len(matrix), len(ids))
        self.assertIn(('android13', '5.10', '198'), ids)
        for cfg in matrix:
            self.assertRegex(cfg['susfs_commit'], r'^[0-9a-f]{40}$')
        self.assertEqual(['78', '90', '99', '124', '145'],
                         [c['sub_level'] for c in matrix if c['kernel'] == '6.1'])

    def test_summary_includes_failures_cancelled_and_missing(self):
        matrix = matrix_generator.generate_build_matrix()[:4]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for cfg, status in zip(matrix, ['success', 'failure', 'cancelled']):
                name = f"{cfg['android']}-{cfg['kernel']}-{cfg['sub_level']}"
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
        import hashlib
        previous_cwd = Path.cwd()
        try:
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
                def stub_run(cmd, check=True, capture_output=False):
                    if cmd.startswith('lz4 '):
                        (dist / 'Image.lz4').write_bytes(b'lz4-image')
                        return subprocess.CompletedProcess(cmd, 0, '', '')
                    return orig_run(cmd, check=check, capture_output=capture_output)

                with patch.object(builder, '_run_cmd', side_effect=stub_run):
                    builder.patch_kpm_image()
                self.assertTrue((dist / 'Image.lz4').is_file())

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
        finally:
            os.chdir(previous_cwd)


if __name__ == '__main__':
    unittest.main()
