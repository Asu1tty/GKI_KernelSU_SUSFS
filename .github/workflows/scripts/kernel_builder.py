"""GKI Kernel 构建器。

结合上游 6.12 / 6.18 / 16K 页大小与同步加固能力，同时保留本仓库的
参数化 KPM（空 superkey + SHA-256 校验 + Image.lz4 重建）、
SukiSU 版本号固定（如 41150）与 AVC log spoofing（feature id 10003）。
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from config import (
    ANYKERNEL_CONFIG,
    BBG_CONFIG,
    KSU_REPO_CONFIG,
    LEGACY_FIXES,
    OP8E_PATCH_URL,
    SUKISU_PATCH_REPO_CONFIG,
    SUSFS_618_BRANCH,
    SUSFS_618_BUNDLE,
    SUSFS_COMPAT_SCRIPTS,
    SUSFS_REPO_CONFIG,
    TOOLCHAIN_CONFIG,
    BuildConfig,
    normalize_kpm_version,
)
from patch_compat import (
    adapt_memory_ptshare_gup,
    adapt_namespace_clone_mnt_t_flags,
    adapt_namespace_context,
    adapt_stat_vfs_getattr_error_check,
)

logger = logging.getLogger(__name__)

AVC_LOG_SPOOF_PATCH_DIR = (
    Path(__file__).resolve().parent.parent / "patches" / "avc_log_spoofing"
)


def q(value) -> str:
    """Shell 参数转义。"""
    return shlex.quote(str(value))


@dataclass
class BuildResult:
    success: bool
    config: BuildConfig
    message: str = ""
    artifacts: list = field(default_factory=list)
    build_time: Optional[float] = None


class ShellCommand:
    _active: Optional[subprocess.Popen] = None
    _signal_handlers_ready = False

    def __init__(self, cwd: Optional[str] = None, env: Optional[dict] = None):
        self.cwd = str(cwd) if cwd else None
        self.env = env or os.environ.copy()

    @staticmethod
    def _kill_group(proc: subprocess.Popen) -> None:
        """杀掉命令所在的整个进程组，防止 repo sync/git/make 孤儿继续运行。"""
        pgid = None
        try:
            pgid = os.getpgid(proc.pid)
        except OSError:
            pass
        if pgid is not None and pgid > 1 and pgid != os.getpgid(0):
            try:
                os.killpg(pgid, signal.SIGKILL)
                return
            except OSError:
                pass
        try:
            proc.kill()
        except ProcessLookupError:
            pass

    @classmethod
    def _install_signal_handlers(cls) -> None:
        if cls._signal_handlers_ready:
            return

        def _cleanup(signum, _frame):
            proc = cls._active
            if proc is not None and proc.poll() is None:
                cls._kill_group(proc)
            raise SystemExit(128 + signum)

        for sig in (signal.SIGTERM, signal.SIGHUP):
            try:
                signal.signal(sig, _cleanup)
            except (ValueError, OSError):
                pass
        cls._signal_handlers_ready = True

    @classmethod
    def _start(cls, *args, **kwargs) -> subprocess.Popen:
        cls._install_signal_handlers()
        proc = subprocess.Popen(*args, start_new_session=True, **kwargs)
        cls._active = proc
        return proc

    @classmethod
    def _release(cls, proc: subprocess.Popen) -> None:
        if cls._active is proc:
            cls._active = None

    def run(
        self,
        cmd: str,
        cwd: Optional[str] = None,
        check: bool = True,
        capture_output: bool = False,
        timeout: Optional[int] = None,
        log_file: Optional[Path] = None,
    ) -> subprocess.CompletedProcess:
        logger.info("$ %s", cmd)
        if log_file is not None and not capture_output:
            return self._run_logged(cmd, cwd, check, timeout, Path(log_file))

        proc = self._start(
            cmd,
            shell=True,
            cwd=str(cwd) if cwd else self.cwd,
            env=self.env,
            stdout=subprocess.PIPE if capture_output else None,
            stderr=subprocess.PIPE if capture_output else None,
            text=True,
        )
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            self._kill_group(proc)
            proc.wait()
            logger.error("命令超时: %s", cmd)
            raise
        except BaseException:
            self._kill_group(proc)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
            raise
        finally:
            self._release(proc)

        result = subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)

        if check and result.returncode != 0:
            logger.error("命令失败 (exit %s): %s", result.returncode, cmd)
            if capture_output:
                if result.stdout:
                    logger.error("stdout: %s", result.stdout.strip()[-2000:])
                if result.stderr:
                    logger.error("stderr: %s", result.stderr.strip()[-2000:])
            raise subprocess.CalledProcessError(
                result.returncode, cmd, output=result.stdout, stderr=result.stderr
            )
        return result

    def _run_logged(
        self,
        cmd: str,
        cwd: Optional[str],
        check: bool,
        timeout: Optional[int],
        log_file: Path,
    ) -> subprocess.CompletedProcess:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        with open(log_file, "a", encoding="utf-8", errors="replace") as log:
            stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            log.write(f"\n===== {stamp} =====\n$ {cmd}\n")
            log.flush()

            proc = self._start(
                cmd,
                shell=True,
                cwd=str(cwd) if cwd else self.cwd,
                env=self.env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            try:
                if proc.stdout is not None:
                    for line in proc.stdout:
                        sys.stdout.write(line)
                        sys.stdout.flush()
                        log.write(line)
                        log.flush()
                returncode = proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self._kill_group(proc)
                proc.wait()
                log.write(f"[timeout] {cmd}\n")
                log.flush()
                logger.error("命令超时: %s", cmd)
                raise
            except BaseException:
                self._kill_group(proc)
                proc.wait()
                raise
            finally:
                self._release(proc)

        result = subprocess.CompletedProcess(cmd, returncode)
        if check and returncode != 0:
            logger.error("命令失败 (exit %s): %s", returncode, cmd)
            raise subprocess.CalledProcessError(returncode, cmd)
        return result

    def output(self, cmd: str, cwd: Optional[str] = None) -> str:
        result = self.run(cmd, cwd=cwd, check=False, capture_output=True)
        return result.stdout.strip() if result.returncode == 0 else ""


class KernelBuilder:
    KSU_CONFIG = """
# === KernelSU Config ===
CONFIG_KSU=y
"""

    TMPFS_CONFIG = """
# === TMPFS Config ===
CONFIG_TMPFS_XATTR=y
CONFIG_TMPFS_POSIX_ACL=y
"""

    NETWORK_CONFIG = """
# === Network Config ===
CONFIG_IP_NF_TARGET_TTL=y
CONFIG_IP6_NF_TARGET_HL=y
CONFIG_IP6_NF_MATCH_HL=y
"""

    BBR_CONFIG = """
# === BBR Config ===
CONFIG_TCP_CONG_ADVANCED=y
CONFIG_TCP_CONG_BBR=y
CONFIG_NET_SCH_FQ=y
CONFIG_TCP_CONG_BIC=n
CONFIG_TCP_CONG_WESTWOOD=n
CONFIG_TCP_CONG_HTCP=n
"""

    SUSFS_CONFIG = """
# === SUSFS Config ===
CONFIG_KSU_SUSFS=y
CONFIG_KSU_SUSFS_INLINE_HOOK=y
CONFIG_KSU_SUSFS_SUS_MOUNT=y
CONFIG_KSU_SUSFS_SUS_KSTAT=y
CONFIG_KSU_SUSFS_SPOOF_UNAME=y
CONFIG_KSU_SUSFS_ENABLE_LOG=y
CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS=y
CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG=y
CONFIG_KSU_SUSFS_OPEN_REDIRECT=y
CONFIG_KSU_SUSFS_SUS_MAP=y
CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER=y
"""

    ZRAM_CONFIG_5_10 = "CONFIG_ZSMALLOC=y\nCONFIG_ZRAM=y\nCONFIG_MODULE_SIG=n\nCONFIG_CRYPTO_LZO=y\nCONFIG_ZRAM_DEF_COMP_LZ4KD=y\n"
    ZRAM_CONFIG_COMMON = "CONFIG_CRYPTO_LZ4HC=y\nCONFIG_CRYPTO_LZ4K=y\nCONFIG_CRYPTO_LZ4KD=y\nCONFIG_CRYPTO_842=y\nCONFIG_CRYPTO_LZ4K_OPLUS=y\nCONFIG_ZRAM_WRITEBACK=y\n"

    def __init__(self, config: BuildConfig, workspace: str):
        self.config = config
        self.workspace = Path(workspace).resolve()
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.env = os.environ.copy()
        self.shell = ShellCommand(cwd=str(self.workspace), env=self.env)

        self.work_dir = self.workspace / config.config_name
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.susfs_dir = self.workspace / "susfs4ksu"
        self.sukisu_patch_dir = self.workspace / "SukiSU_patch"
        self.anykernel_dir = self.workspace / "AnyKernel3"
        self.toolchain_dir = self.workspace / "toolchain"
        self.mkbootimg_dir = self.workspace / "mkbootimg"
        self.repo_path: Optional[Path] = None

        self.ksu_ref_actual: Optional[str] = None
        self.ksu_commit_actual: Optional[str] = None
        self.kpimg_sha256_actual: Optional[str] = None
        self.kpimg_version_actual: Optional[str] = None

        self._setup_env()

    # ------------------------------------------------------------------
    # 基础助手
    # ------------------------------------------------------------------

    def _setup_env(self):
        self.env["CONFIG"] = self.config.config_name
        self.env["CCACHE_COMPILERCHECK"] = "%compiler% -dumpmachine; %compiler% -dumpversion"
        self.env["CCACHE_NOHASHDIR"] = "true"
        self.env["CCACHE_HARDLINK"] = "true"
        self.env["GIT_TERMINAL_PROMPT"] = "0"
        self.env["GIT_PAGER"] = "cat"
        self.env["PAGER"] = "cat"
        self.shell.env = self.env

    def _run(
        self,
        cmd: str,
        cwd: Optional[Path] = None,
        log_file: Optional[Path] = None,
        **kwargs,
    ) -> subprocess.CompletedProcess:
        return self.shell.run(cmd, cwd=cwd, log_file=log_file, **kwargs)

    # 兼容测试或外部脚本直接 patch `_run_cmd`
    def _run_cmd(
        self,
        cmd: str,
        cwd: Optional[Path] = None,
        **kwargs,
    ) -> subprocess.CompletedProcess:
        return self._run(cmd, cwd=cwd, **kwargs)

    def _build_log_path(self) -> Path:
        common_dir = self.work_dir / "common"
        base = common_dir if common_dir.is_dir() else self.work_dir
        return base / f"build-{self.config.config_name}.log"

    def _git_output(self, args: list, cwd: Path) -> str:
        return self.shell.output("git " + " ".join(q(a) for a in args), cwd=cwd)

    def _read(self, path: Path) -> str:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()

    def _write(self, path: Path, content: str) -> None:
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)

    def _append(self, path: Path, content: str) -> None:
        with open(path, "a", encoding="utf-8") as f:
            f.write(content)

    def _fetch(self, url: str, dest: Path, required: bool = True) -> bool:
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        result = self._run_cmd(
            f"curl -fSL --retry 3 --connect-timeout 20 -o {q(dest)} {q(url)}",
            cwd=self.workspace,
            check=False,
            capture_output=True,
        )
        ok = result.returncode == 0 and dest.exists() and dest.stat().st_size > 0
        if not ok:
            message = f"下载失败: {url}"
            if required:
                raise RuntimeError(message)
            logger.warning("%s (已跳过)", message)
        return ok

    def _apply_patch(
        self, patch_file: Path, cwd: Path, required: bool = True, fuzz: int = 3
    ) -> bool:
        patch_file = Path(patch_file)
        if not patch_file.exists():
            if required:
                raise FileNotFoundError(f"补丁不存在: {patch_file}")
            logger.warning("补丁不存在，跳过: %s", patch_file)
            return False

        probe = self._run_cmd(
            f"patch -p1 -F{fuzz} --batch --dry-run -i {q(patch_file)}",
            cwd=cwd,
            check=False,
            capture_output=True,
        )
        if probe.returncode != 0:
            detail = ((probe.stdout or "") + (probe.stderr or "")).strip()
            if required:
                raise RuntimeError(f"补丁无法应用: {patch_file.name}\n{detail[-2000:]}")
            logger.warning("补丁无法应用，跳过: %s\n%s", patch_file.name, detail[-2000:])
            return False

        self._run_cmd(f"patch -p1 -F{fuzz} --batch -i {q(patch_file)}", cwd=cwd)
        logger.info("补丁已应用: %s", patch_file.name)
        return True

    # ------------------------------------------------------------------
    # 仓库与工具链
    # ------------------------------------------------------------------

    def clone_patch_repositories(self):
        logger.info("=== 开始克隆补丁仓库 ===")
        if not self.config.use_susfs:
            logger.info("未启用 SUSFS，跳过 SUSFS 仓库")
        elif self.config.kernel_version == "6.18":
            self._materialise_susfs_618()
        else:
            url, branch = self._susfs_repo()
            self._clone_repo("SUSFS", self.susfs_dir, url, branch)

        self._clone_repo(
            "SukiSU Patch",
            self.sukisu_patch_dir,
            SUKISU_PATCH_REPO_CONFIG["repo_url"],
            None,
        )

        if self.config.use_susfs:
            self._apply_susfs_commit()
        logger.info("=== 补丁仓库克隆完成 ===")

    def clone_repositories(self):
        logger.info("=== 开始克隆仓库 ===")
        self.clone_patch_repositories()
        self.clone_anykernel()
        logger.info("=== 仓库克隆完成 ===")

    def clone_anykernel(self):
        self._clone_repo(
            "AnyKernel3",
            self.anykernel_dir,
            ANYKERNEL_CONFIG["repo_url"],
            ANYKERNEL_CONFIG["branch"],
        )

    def _susfs_repo(self) -> tuple:
        if self.config.kernel_version == "6.12":
            return SUSFS_REPO_CONFIG["android16_url"], self.config.kernel_branch
        return SUSFS_REPO_CONFIG["default_url"], self.config.kernel_branch

    def _clone_repo(self, name: str, dest: Path, url: str, branch: Optional[str]):
        if dest.exists():
            self._sync_repo(name, dest, url, branch)
            return
        logger.info("克隆 %s...", name)
        cmd = f"git clone {q(url)}"
        if branch:
            cmd += f" -b {q(branch)}"
        cmd += f" {q(dest)}"
        self._run_cmd(cmd, cwd=self.workspace)

    def _sync_repo(
        self,
        name: str,
        dest: Path,
        url: str,
        branch: Optional[str],
        clean: bool = True,
    ):
        if not (dest / ".git").exists():
            logger.info("%s 已存在但不是 git 仓库，跳过同步", name)
            return

        origin = self._git_output(["remote", "get-url", "origin"], dest)
        if url and origin != url:
            logger.info("%s origin 切换: %s -> %s", name, origin or "未知", url)
            self._run_cmd(f"git remote set-url origin {q(url)}", cwd=dest)

        fetched = self._run_cmd(
            "git fetch origin --prune",
            cwd=dest,
            check=False,
            capture_output=True,
            timeout=600,
        )

        if not branch:
            upstream = self._git_output(
                ["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"], dest
            )
            if not upstream:
                logger.warning("%s 没有跟踪分支，保留当前状态", name)
                return
            self._reset_repo_tree(dest, upstream, clean)
            logger.info("%s 已同步: %s", name, upstream)
            return

        target = f"origin/{branch}"
        if not self._git_output(["rev-parse", "--verify", target], dest):
            detail = ((fetched.stdout or "") + (fetched.stderr or "")).strip()
            raise RuntimeError(
                f"{name} 远端没有分支 {branch}（origin: {url}）"
                + (f": {detail[-500:]}" if detail else "")
            )

        current = self._git_output(["rev-parse", "--abbrev-ref", "HEAD"], dest)
        if current != branch:
            logger.info("%s 切换分支: %s -> %s", name, current or "未知", branch)
        switched = self._run_cmd(
            f"git checkout -f -B {q(branch)} {q(target)}",
            cwd=dest,
            check=False,
            timeout=600,
        )
        if switched.returncode != 0:
            raise RuntimeError(f"{name} 切换到分支 {branch} 失败: {dest}")
        if clean:
            self._run_cmd("git clean -fdx", cwd=dest, check=False, timeout=600)
        logger.info("%s 已同步到 %s", name, target)

    def _reset_repo_tree(self, dest: Path, target: str, clean: bool) -> None:
        self._run_cmd(f"git reset --hard {q(target)}", cwd=dest, check=False, timeout=600)
        if clean:
            self._run_cmd("git clean -fdx", cwd=dest, check=False, timeout=600)

    def _materialise_susfs_618(self):
        """6.18 没有上游 SUSFS 分支，使用随仓库内置的 6.12 -> 6.18 移植。"""
        logger.info("使用内置 SUSFS %s 移植（来源: %s）", SUSFS_618_BRANCH, SUSFS_618_BUNDLE)
        if not SUSFS_618_BUNDLE.is_dir():
            raise RuntimeError(f"缺少内置 6.18 SUSFS 移植目录: {SUSFS_618_BUNDLE}")

        if self.susfs_dir.exists() and (self.susfs_dir / ".git").exists():
            shutil.rmtree(self.susfs_dir, ignore_errors=True)
        dest = self.susfs_dir / "kernel_patches"
        shutil.copytree(SUSFS_618_BUNDLE, dest, dirs_exist_ok=True)
        required = (
            "50_add_susfs_in_gki-android17-6.18.patch",
            "fs/susfs.c",
            "include/linux/susfs.h",
            "include/linux/susfs_def.h",
        )
        missing = [rel for rel in required if not (dest / rel).exists()]
        if missing:
            raise RuntimeError(f"内置 6.18 SUSFS 移植不完整: {', '.join(missing)}")

    def _run_vendor_script(self, script: str, *args, cwd: Path) -> subprocess.CompletedProcess:
        path = SUSFS_COMPAT_SCRIPTS / script
        if not path.exists():
            raise RuntimeError(f"缺少兼容脚本: {path}")
        cmd = f"{q(sys.executable)} {q(path)}"
        if args:
            cmd += " " + " ".join(q(a) for a in args)
        return self._run_cmd(cmd, cwd=cwd)

    def _apply_susfs_commit(self):
        if not self.config.susfs_commit:
            return
        if not (self.susfs_dir / ".git").exists():
            logger.warning("SUSFS 不是 git 仓库（内置移植），忽略 susfs_commit")
            return

        ref = self.config.susfs_commit
        self._run_cmd(
            "git fetch origin --tags --prune",
            cwd=self.susfs_dir,
            check=False,
            timeout=600,
        )
        if ref.startswith("HEAD~"):
            self._run_cmd(f"git reset --hard {q(ref)}", cwd=self.susfs_dir, timeout=600)
        else:
            self._run_cmd(f"git checkout {q(ref)}", cwd=self.susfs_dir, timeout=600)
        commit = self._git_output(["rev-parse", "--short=12", "HEAD"], self.susfs_dir)
        logger.info("SUSFS 已切换到 %s (%s)", ref, commit)

    def clone_toolchain(self):
        logger.info("=== 克隆工具链 ===")
        if not self.toolchain_dir.exists():
            self._run_cmd(
                f"git clone {q(TOOLCHAIN_CONFIG['aosp_mirror'] + '/kernel/prebuilts/build-tools')} "
                f"-b {q(TOOLCHAIN_CONFIG['build_tools_branch'])} --depth 1 {q(self.toolchain_dir)}",
                cwd=self.workspace,
            )
        if not self.mkbootimg_dir.exists():
            self._run_cmd(
                f"git clone {q(TOOLCHAIN_CONFIG['aosp_mirror'] + '/platform/system/tools/mkbootimg')} "
                f"-b {q(TOOLCHAIN_CONFIG['mkbootimg_branch'])} --depth 1 {q(self.mkbootimg_dir)}",
                cwd=self.workspace,
            )

        self.env["AVBTOOL"] = str(self.toolchain_dir / "linux-x86/bin/avbtool")
        self.env["MKBOOTIMG"] = str(self.mkbootimg_dir / "mkbootimg.py")
        self.env["UNPACK_BOOTIMG"] = str(self.mkbootimg_dir / "unpack_bootimg.py")
        if "BOOT_SIGN_KEY_PATH" in os.environ:
            self.env["BOOT_SIGN_KEY_PATH"] = os.environ["BOOT_SIGN_KEY_PATH"]
        self.shell.env = self.env
        logger.info("=== 工具链准备完成 ===")

    def setup_repo_tool(self):
        logger.info("=== 安装 repo 工具 ===")
        repo_dir = self.workspace / "git-repo"
        repo_dir.mkdir(exist_ok=True)
        self.repo_path = repo_dir / "repo"
        if not self.repo_path.exists():
            self._fetch("https://storage.googleapis.com/git-repo-downloads/repo", self.repo_path)
            self._run_cmd(f"chmod a+rx {q(self.repo_path)}")
        self.env["REPO"] = str(self.repo_path)
        self.shell.env = self.env

    def _reset_kernel_tree(self):
        common_dir = self.work_dir / "common"
        if not (common_dir / ".git").exists():
            return

        status = self._run_cmd(
            "git status --porcelain",
            cwd=common_dir,
            check=False,
            capture_output=True,
        )
        dirty = [
            line
            for line in (status.stdout or "").splitlines()
            if line.strip()
            and not (line.startswith("??") and line.rstrip().endswith(".log"))
        ]
        if status.returncode == 0 and not dirty:
            logger.info("内核树干净，跳过重置")
            return

        logger.info("=== 清理上次构建残留（git reset --hard + git clean -fdx） ===")
        self._run_cmd("git reset --hard HEAD", cwd=common_dir)
        self._run_cmd("git clean -fdx -e '*.log'", cwd=common_dir)

    def _clean_previous_outputs(self):
        for name in ("out", "bootimgs"):
            path = self.work_dir / name
            if path.exists():
                logger.info("清理上次构建输出: %s", path)
                shutil.rmtree(path, ignore_errors=True)

        patterns = (
            "Image",
            "Image.gz",
            "Image.lz4",
            "*-boot.img",
            "*-boot-gz.img",
            "*-boot-lz4.img",
            "*-AnyKernel3*.zip",
            "build-info-*.json",
        )
        removed = []
        for pattern in patterns:
            for path in self.work_dir.glob(pattern):
                if not path.is_file():
                    continue
                try:
                    path.unlink()
                    removed.append(path.name)
                except OSError as exc:
                    logger.warning("无法删除旧产物 %s: %s", path, exc)
        if removed:
            logger.info("已清理旧打包产物: %s", ", ".join(sorted(removed)))

    def _kill_stale_downloads(self):
        proc_root = Path("/proc")
        if not proc_root.is_dir():
            return

        roots = [
            str(self.work_dir),
            str(self.susfs_dir),
            str(self.sukisu_patch_dir),
            str(self.anykernel_dir),
            str(self.workspace / "kpm-tools"),
        ]

        def inside(path: str) -> bool:
            return any(path == root or path.startswith(root + os.sep) for root in roots)

        killed = []
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            if pid == os.getpid():
                continue
            try:
                cwd = os.readlink(entry / "cwd")
            except OSError:
                continue
            if not inside(cwd):
                continue
            try:
                cmdline = (entry / "cmdline").read_bytes().replace(b"\x00", b" ").decode(
                    "utf-8", "replace"
                )
            except OSError:
                continue
            if "repo" not in cmdline and "git" not in cmdline:
                continue
            try:
                pgid = os.getpgid(pid)
            except OSError:
                continue
            try:
                if pgid > 1 and pgid != os.getpgid(0):
                    os.killpg(pgid, signal.SIGKILL)
                else:
                    os.kill(pid, signal.SIGKILL)
            except OSError:
                continue
            killed.append(pid)

        if killed:
            logger.info("已清理上次残留的下载进程: %s", ", ".join(str(p) for p in killed))

    def init_and_sync_kernel(self):
        logger.info("=== 初始化和同步内核源代码 ===")
        if not self.repo_path:
            raise RuntimeError("repo 工具尚未安装")

        self._reset_kernel_tree()

        formatted_branch = self.config.formatted_branch
        self._run_cmd(
            f"{q(self.repo_path)} init --depth=1 -u https://android.googlesource.com/kernel/manifest "
            f"-b common-{formatted_branch} --repo-rev=v2.16",
            cwd=self.work_dir,
        )

        common_revision = self._pin_archived_common_branch(formatted_branch)

        sync_cmd = (
            f"{q(self.repo_path)} --trace sync -c -j$(nproc --all) "
            "--no-tags --fail-fast"
        )
        logger.info("同步内核源代码...")
        attempts = 3
        for attempt in range(1, attempts + 1):
            try:
                self._run_cmd(sync_cmd, cwd=self.work_dir)
                break
            except subprocess.CalledProcessError:
                if attempt >= attempts:
                    raise
                logger.warning(
                    "repo sync 失败（第 %d/%d 次），清理残留进程后重试",
                    attempt,
                    attempts,
                )
                self._kill_stale_downloads()

        common_dir = self.work_dir / "common"
        if not common_dir.exists():
            raise RuntimeError("repo sync 失败，common 目录不存在")

        self._apply_legacy_fixes(common_revision)
        logger.info("=== 内核源代码同步完成 ===")

    COMMON_REPO_URL = "https://android.googlesource.com/kernel/common"

    def _remote_refs(self, pattern: str, heads: bool) -> Optional[str]:
        kind = "--heads" if heads else "--tags"
        result = self.shell.run(
            f"git ls-remote {kind} {q(self.COMMON_REPO_URL)} {q(pattern)}",
            check=False,
            capture_output=True,
        )
        if result.returncode != 0:
            return None
        return (result.stdout or "").strip()

    def _resolve_common_revision(self, branch: str) -> Optional[str]:
        direct = self._remote_refs(f"refs/heads/{branch}", True)
        if direct is None:
            logger.warning("无法查询 kernel/common（网络异常），先按 manifest 分支继续")
            return branch
        if direct:
            return branch
        if self._remote_refs(f"refs/heads/deprecated/{branch}", True):
            return f"deprecated/{branch}"

        refs = self._remote_refs(f"refs/tags/{branch}_r*", False) or ""
        names = []
        for line in refs.splitlines():
            _, _, ref = line.partition("\t")
            if ref.startswith("refs/tags/") and not ref.endswith("^{}"):
                names.append(ref[len("refs/tags/"):])
        if not names:
            return None
        first = f"{branch}_r1"
        if first in names:
            return f"refs/tags/{first}"

        def release_no(name: str) -> int:
            match = re.search(r"_r(\d+)$", name)
            return int(match.group(1)) if match else 1 << 30

        return f"refs/tags/{min(names, key=release_no)}"

    def _extract_common_project_children(self) -> list[str]:
        """保留 default.xml 中 kernel/common 原有的 <linkfile>/<copyfile> 子元素。"""
        manifest_path = self.work_dir / ".repo/manifests/default.xml"
        if not manifest_path.is_file():
            return []
        try:
            root = ET.parse(manifest_path).getroot()
        except ET.ParseError:
            return []
        for proj in root.findall("project"):
            if proj.attrib.get("name") == "kernel/common":
                children = []
                for child in proj:
                    if child.tag in ("linkfile", "copyfile"):
                        children.append("    " + ET.tostring(child, encoding="unicode").strip())
                return children
        return []

    def _pin_archived_common_branch(self, branch: str) -> str:
        explicit = (self.config.common_revision or "").strip()
        if explicit:
            revision = explicit
        else:
            revision = self._resolve_common_revision(branch)
            if revision is None:
                raise RuntimeError(
                    f"kernel/common 上找不到 {branch}（deprecated/ 与 {branch}_r* 标签均不存在），"
                    "该内核版本已被上游移除"
                )

        override = self.work_dir / ".repo/local_manifests/common-revision.xml"
        if revision == branch:
            if override.exists():
                override.unlink()
            return revision

        children = self._extract_common_project_children()
        override.parent.mkdir(parents=True, exist_ok=True)
        if children:
            body = "\n".join(children)
            project_xml = (
                f'  <project path="common" name="kernel/common" revision="{revision}">\n'
                f"{body}\n"
                "  </project>\n"
            )
        else:
            project_xml = f'  <project path="common" name="kernel/common" revision="{revision}" />\n'
        self._write(
            override,
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            "<manifest>\n"
            '  <remove-project name="kernel/common" />\n'
            f"{project_xml}"
            "</manifest>\n",
        )
        if explicit:
            logger.info("kernel/common 显式固定到 %s（manifest 分支 %s）", revision, branch)
        else:
            logger.info("kernel/common 使用 %s（manifest 分支 %s 已归档）", revision, branch)
        return revision

    def _apply_legacy_fixes(self, remote_branch: str = ""):
        av, kv = self.config.android_version, self.config.kernel_version
        sub = self.config.get_sub_level_int()
        is_deprecated = "deprecated" in remote_branch
        common_dir = self.work_dir / "common"

        if is_deprecated and av == "android13" and kv == "5.15" and sub and sub < 123:
            fix = common_dir / "fix-5.15.patch"
            if self._fetch(LEGACY_FIXES["android13-5.15-below-123"]["url"], fix, required=False):
                self._apply_patch(fix, common_dir, required=False)

        if av == "android12" and kv == "5.10" and sub and sub < 136:
            fix = common_dir / "fix-fdinfo.patch"
            if self._fetch(LEGACY_FIXES["android12-5.10-below-136"]["url"], fix, required=False):
                self._apply_patch(fix, common_dir, required=False)

    def apply_toolchain_fixes(self):
        """构建前的源码兼容修复（kallsyms / resolve_btfids / 6.18 protected symbols）。"""
        self._fix_kallsyms_on_each_symbol()
        self._fix_resolve_btfids_fatal_warnings()
        self._fix_module_protected_symbols()

        if self.config.kernel_version not in ("6.12", "6.18"):
            return
        makefile = self.work_dir / "common/tools/bpf/resolve_btfids/Makefile"
        if not makefile.exists():
            return
        content = self._read(makefile)
        old = "$(Q)$(MAKE) -C $(SUBCMD_SRC) OUTPUT=$(abspath $(dir $@))/ $(abspath $@)"
        new = (
            '$(Q)$(MAKE) -C $(SUBCMD_SRC) EXTRA_CFLAGS="$(CFLAGS)" '
            "OUTPUT=$(abspath $(dir $@))/ $(abspath $@)"
        )
        if old in content and "EXTRA_CFLAGS" not in content:
            logger.info("应用 resolve_btfids EXTRA_CFLAGS 修复 (glibc >= 2.38)")
            self._write(makefile, content.replace(old, new))

    def _fix_resolve_btfids_fatal_warnings(self):
        if self.config.kernel_version not in ("6.12", "6.18"):
            return
        script = self.work_dir / "common/scripts/link-vmlinux.sh"
        if not script.exists():
            return

        content = self._read(script)
        old = (
            '\tRESOLVE_BTFIDS_ARGS=""\n'
            "\tif is_enabled CONFIG_WERROR; then\n"
            '\t\tRESOLVE_BTFIDS_ARGS=" --fatal_warnings "\n'
            "\tfi\n"
        )
        if old in content:
            self._write(script, content.replace(old, '\tRESOLVE_BTFIDS_ARGS=""\n'))
            logger.info("resolve_btfids: 移除 --fatal_warnings（重复 BTF 类型降级为警告）")
            return

        if " --fatal_warnings " in content:
            self._write(script, content.replace(" --fatal_warnings ", " "))
            logger.info("resolve_btfids: 移除 --fatal_warnings（重复 BTF 类型降级为警告）")

    def _fix_module_protected_symbols(self):
        """6.18: respect module.sig_enforce when checking KSYM_FLAG_PROTECTED.

        Rebuilt standalone GKI Images use an ephemeral signing key, so stock
        Google GKI/virtio .ko modules have mod->sig_ok == false and fail with
        -EACCES ('Cannot use protected symbol') even with module.sig_enforce=0.
        """
        if self.config.kernel_version != "6.18":
            return
        path = self.work_dir / "common/kernel/module/main.c"
        if not path.exists():
            return
        content = self._read(path)
        old = (
            "#ifdef CONFIG_MODULE_SIG\n"
            "\tif (fsa.is_protected && !mod->sig_ok) {\n"
        )
        new = (
            "#ifdef CONFIG_MODULE_SIG\n"
            "\tif (is_module_sig_enforced() && fsa.is_protected && !mod->sig_ok) {\n"
        )
        if new in content:
            return
        if old not in content:
            logger.warning("kernel/module/main.c 未找到预期的 is_protected 校验锚点，跳过")
            return
        self._write(path, content.replace(old, new, 1))
        logger.info("6.18 module/main.c: protected symbol 校验改为遵循 is_module_sig_enforced()")

    def _fix_kallsyms_on_each_symbol(self):
        path = self.work_dir / "common/kernel/kallsyms.c"
        if not path.exists():
            return

        lines = self._read(path).split("\n")
        def_idx = next(
            (
                i
                for i, line in enumerate(lines)
                if line.startswith("int kallsyms_on_each_symbol(")
            ),
            None,
        )
        if def_idx is None:
            return

        guard_idx = None
        for i in range(def_idx - 1, max(def_idx - 12, -1), -1):
            stripped = lines[i].strip()
            if stripped.startswith("#endif") or stripped.startswith("#else"):
                break
            if "".join(stripped.split()) == "#ifdefCONFIG_LIVEPATCH":
                guard_idx = i
                break
        if guard_idx is None:
            return

        end_idx = next(
            (
                i
                for i in range(def_idx, len(lines))
                if lines[i].strip().startswith("#endif")
                and "CONFIG_LIVEPATCH" in lines[i]
            ),
            None,
        )
        if end_idx is None:
            logger.warning("kallsyms_on_each_symbol 找到 #ifdef 但没有匹配的 #endif，跳过")
            return

        del lines[end_idx]
        del lines[guard_idx]
        self._write(path, "\n".join(lines))
        logger.info("kallsyms_on_each_symbol: 已移除 CONFIG_LIVEPATCH 限制（5.15 兼容）")

    # ------------------------------------------------------------------
    # KernelSU / SUSFS / 补丁
    # ------------------------------------------------------------------

    def add_kernel_supatch(self):
        if not self.config.support_op8e:
            return
        logger.info("=== 添加 OnePlus 8E 支持补丁 ===")
        drivers_dir = self.work_dir / "common/drivers"
        if not drivers_dir.exists():
            return
        if not self._fetch(OP8E_PATCH_URL, drivers_dir / "hmbird_patch.c", required=False):
            return
        makefile = drivers_dir / "Makefile"
        if makefile.exists() and "hmbird_patch.o" not in self._read(makefile):
            self._append(makefile, "obj-y += hmbird_patch.o\n")

    def add_kernelsu(self):
        ref = self.config.kernelsu_ref
        repo_url = KSU_REPO_CONFIG["repo_url"]
        logger.info("=== 添加 KernelSU (repo: %s, ref: %s) ===", repo_url, ref)

        ksu_dir = self.work_dir / "KernelSU"
        git_http_flags = "-c http.version=HTTP/1.1"
        if (ksu_dir / ".git").exists():
            origin = self._git_output(["remote", "get-url", "origin"], ksu_dir)
            if origin != repo_url:
                self._run_cmd(f"git remote set-url origin {q(repo_url)}", cwd=ksu_dir)
            self._run_cmd(f"git {git_http_flags} fetch origin --tags --prune", cwd=ksu_dir, timeout=600)
        else:
            if ksu_dir.exists():
                shutil.rmtree(ksu_dir, ignore_errors=True)
            self._run_cmd(f"git {git_http_flags} clone {q(repo_url)} {q(ksu_dir)}", cwd=self.work_dir, timeout=600)

        target = (
            self._git_output(["rev-parse", "--verify", f"origin/{ref}^{{commit}}"], ksu_dir)
            or self._git_output(["rev-parse", "--verify", f"{ref}^{{commit}}"], ksu_dir)
        )
        if not target:
            self._run_cmd(f"git {git_http_flags} fetch origin {q(ref)}", cwd=ksu_dir, check=False, timeout=600)
            target = (
                self._git_output(["rev-parse", "--verify", f"{ref}^{{commit}}"], ksu_dir)
                or self._git_output(["rev-parse", "--verify", "FETCH_HEAD^{commit}"], ksu_dir)
            )
        if not target:
            raise RuntimeError(f"无法在 {repo_url} 解析 KernelSU 引用: {ref}")

        self._run_cmd(f"git checkout -f {q(target)}", cwd=ksu_dir)
        self._run_cmd("git clean -fdx", cwd=ksu_dir, check=False)

        if not (ksu_dir / "kernel").exists():
            raise RuntimeError(f"KernelSU 安装失败: {ksu_dir}/kernel 不存在")

        head = self._git_output(["rev-parse", "HEAD"], ksu_dir)
        if head != target:
            raise RuntimeError(
                f"KernelSU 未能切换到 {ref}（期望 {target[:12]}，当前 {head[:12] or 'unknown'}）"
            )

        self.ksu_commit_actual = head[:12]
        self.ksu_ref_actual = ref
        logger.info("KernelSU 实际版本: %s (%s)", self.ksu_ref_actual, self.ksu_commit_actual)

        # 接入 common/drivers/kernelsu
        drivers_dir = self.work_dir / "common/drivers"
        if not drivers_dir.is_dir():
            raise RuntimeError(f"未找到内核驱动目录: {drivers_dir}")
        ksu_link = drivers_dir / "kernelsu"
        if ksu_link.is_symlink() or ksu_link.exists():
            if ksu_link.is_dir() and not ksu_link.is_symlink():
                shutil.rmtree(ksu_link)
            else:
                ksu_link.unlink()
        rel_target = os.path.relpath(ksu_dir / "kernel", drivers_dir)
        ksu_link.symlink_to(rel_target)

        driver_makefile = drivers_dir / "Makefile"
        if driver_makefile.exists() and "kernelsu" not in self._read(driver_makefile):
            self._append(driver_makefile, "\nobj-$(CONFIG_KSU) += kernelsu/\n")

        driver_kconfig = drivers_dir / "Kconfig"
        if driver_kconfig.exists():
            kconfig_text = self._read(driver_kconfig)
            if 'source "drivers/kernelsu/Kconfig"' not in kconfig_text:
                if "endmenu" in kconfig_text:
                    idx = kconfig_text.rfind("endmenu")
                    kconfig_text = (
                        kconfig_text[:idx]
                        + 'source "drivers/kernelsu/Kconfig"\n'
                        + kconfig_text[idx:]
                    )
                else:
                    kconfig_text += '\nsource "drivers/kernelsu/Kconfig"\n'
                self._write(driver_kconfig, kconfig_text)

        if self.config.use_susfs:
            self.ensure_susfs_priority_uid_filter()
        self.pin_ksu_version()
        self._fix_kernelsu_newer_kernels(ksu_dir)

    def ensure_susfs_priority_uid_filter(self):
        """Declare the SUSFS option used by recent builtin KernelSU sources."""
        kconfig = self.work_dir / "KernelSU/kernel/Kconfig"
        content = kconfig.read_text()
        if "config KSU_SUSFS_PRIORITY_UID_FILTER" in content:
            return
        anchor = "config KSU_SUSFS_SUS_PATH\n"
        if anchor not in content:
            raise RuntimeError("KernelSU Kconfig 缺少 SUSFS 配置插入位置")
        option = (
            "config KSU_SUSFS_PRIORITY_UID_FILTER\n"
            '\tbool "Enable priority UID filter"\n'
            "\tdepends on KSU_SUSFS\n"
            "\tdefault y\n\n"
        )
        kconfig.write_text(content.replace(anchor, option + anchor, 1))

    def pin_ksu_version(self):
        if not self.config.ksu_version_code:
            return
        target = int(self.config.ksu_version_code)
        logger.info("=== 钉住内核侧 SukiSU 版本号: %s ===", target)
        version_mk = self.work_dir / "KernelSU/kernel/kbuild-config/version.mk"
        makefile = version_mk if version_mk.exists() else (self.work_dir / "KernelSU/kernel/Makefile")
        if not makefile.exists():
            raise RuntimeError(f"未找到 KernelSU 版本配置文件: {makefile}，无法钉住版本号")
        content = self._read(makefile)
        m_base = re.search(r"^VERSION_BASE\s*:=\s*(\d+)", content, re.MULTILINE)
        m_offset = re.search(r"^VERSION_OFFSET\s*:=\s*(\d+)", content, re.MULTILINE)
        if not m_base or not m_offset:
            raise RuntimeError(f"无法从 {makefile} 解析 VERSION_BASE / VERSION_OFFSET")
        base_val = int(m_base.group(1))
        offset_val = int(m_offset.group(1))
        if "+ $(VERSION_OFFSET)" in content:
            local_count = target - base_val - offset_val
        else:
            local_count = target - base_val + offset_val
        if local_count <= 0:
            raise RuntimeError(f"版本号 {target} 换算出的 LOCAL_COUNT 非法: {local_count}")
        content, replaced = re.subn(
            r"^LOCAL_COUNT\s*:=.*$",
            f"LOCAL_COUNT     := {local_count}",
            content,
            flags=re.MULTILINE,
        )
        if replaced == 0:
            raise RuntimeError(f"{makefile} 中未找到 LOCAL_COUNT，无法钉住版本号")
        self._write(makefile, content)
        logger.info("内核侧 SukiSU 版本号已固定为 %s (LOCAL_COUNT=%s, file=%s)", target, local_count, makefile.name)

    def _has_native_avc_spoof(self) -> bool:
        return (self.work_dir / "KernelSU/kernel/feature/avc_spoof.c").is_file()

    def enable_avc_log_spoofing(self):
        kernel_dir = self.work_dir / "KernelSU/kernel"
        native_avc = kernel_dir / "feature/avc_spoof.c"

        if not self.config.avc_log_spoof_effective:
            logger.info("=== AVC log spoofing 已按配置关闭 ===")
            if native_avc.is_file():
                content = native_avc.read_text()
                updated = content.replace(
                    "static bool ksu_avc_spoof_enabled = true;",
                    "static bool ksu_avc_spoof_enabled = false;",
                    1,
                )
                if updated != content:
                    native_avc.write_text(updated)
                    logger.info("已将原生 feature/avc_spoof.c 默认开关设为关闭")
            return

        if native_avc.is_file():
            logger.info("=== 检测到原生 AVC log spoofing (feature/avc_spoof.c, feature id 10003) ===")
            content = native_avc.read_text()
            updated = content.replace(
                "static bool ksu_avc_spoof_enabled = false;",
                "static bool ksu_avc_spoof_enabled = true;",
                1,
            )
            if updated != content:
                native_avc.write_text(updated)
            return

        logger.info("=== 移植 41150 管理器的 AVC log spoofing 功能 ===")
        feature_dir = kernel_dir / "feature"
        if not feature_dir.is_dir():
            raise RuntimeError(f"KernelSU builtin 源码缺少 feature 目录: {feature_dir}")

        for name in ("avc_log_spoof.c", "avc_log_spoof.h"):
            source = AVC_LOG_SPOOF_PATCH_DIR / name
            if not source.is_file():
                raise RuntimeError(f"缺少 AVC log spoofing 补丁文件: {source}")
            shutil.copy2(source, feature_dir / name)

        uapi_feature = kernel_dir / "include/uapi/feature.h"
        content = uapi_feature.read_text()
        if "KSU_FEATURE_AVC_SPOOF" not in content:
            anchor = "    KSU_FEATURE_MAX\n"
            if anchor not in content:
                raise RuntimeError(f"无法在 {uapi_feature} 中定位 KSU_FEATURE_MAX")
            content = content.replace(
                anchor,
                "    /* SukiSU-Ultra v4.3.0-r2 manager ABI. */\n"
                "    KSU_FEATURE_AVC_SPOOF = 10003,\n\n"
                "    KSU_FEATURE_MAX\n",
                1,
            )
            uapi_feature.write_text(content)

        feature_c = kernel_dir / "policy/feature.c"
        content = feature_c.read_text()
        content = re.sub(r"\b(forced_mask|forced_pending)\b", r"feature_\1", content)
        if '[KSU_FEATURE_AVC_SPOOF] = "avc_spoof"' not in content:
            anchor = '    [KSU_FEATURE_MOUNT_HIDE] = "mount_hide",\n'
            if anchor not in content:
                raise RuntimeError(f"无法在 {feature_c} 中定位 mount_hide feature 名称")
            content = content.replace(
                anchor,
                anchor + '    [KSU_FEATURE_AVC_SPOOF] = "avc_spoof",\n',
                1,
            )
        feature_c.write_text(content)

        ksu_main = kernel_dir / "ksu_main.c"
        content = ksu_main.read_text()
        if '#include "feature/avc_log_spoof.h"' not in content:
            anchor = '#include "feature/mount_hide.h"\n'
            if anchor not in content:
                raise RuntimeError(f"无法在 {ksu_main} 中定位 feature 头文件区")
            content = content.replace(
                anchor,
                anchor + '#include "feature/avc_log_spoof.h"\n',
                1,
            )
        if '#include "feature/avc_log_spoof.c"' not in content:
            anchor = '#include "feature/mount_hide.c"\n'
            if anchor not in content:
                raise RuntimeError(f"无法在 {ksu_main} 中定位 feature 实现区")
            content = content.replace(
                anchor,
                anchor + '#include "feature/avc_log_spoof.c"\n',
                1,
            )
        if "ksu_avc_log_spoof_init();" not in content:
            anchor = "    ksu_mount_hide_init();\n"
            if anchor not in content:
                anchor = "\tksu_mount_hide_init();\n"
            if anchor not in content:
                raise RuntimeError(f"无法在 {ksu_main} 中定位 mount_hide 初始化")
            content = content.replace(
                anchor,
                anchor + "    ksu_avc_log_spoof_init();\n",
                1,
            )
        ksu_main.write_text(content)

        logger.info("KernelSU builtin 已接入 AVC log spoofing (feature id 10003)")

    def verify_avc_log_spoofing(self):
        if not self.config.avc_log_spoof_effective:
            return

        logger.info("=== 校验 AVC log spoofing 集成 ===")
        kernel_dir = self.work_dir / "KernelSU/kernel"
        if self._has_native_avc_spoof():
            checks = {
                kernel_dir / "include/uapi/feature.h": "KSU_FEATURE_AVC_SPOOF = 10003",
                kernel_dir / "policy/feature.c": '[KSU_FEATURE_AVC_SPOOF] = "avc_spoof"',
                kernel_dir / "core/unity.h": '#include "feature/avc_spoof.c"',
                kernel_dir / "feature/avc_spoof.c": "static bool ksu_avc_spoof_enabled = true;",
            }
        else:
            checks = {
                kernel_dir / "include/uapi/feature.h": "KSU_FEATURE_AVC_SPOOF = 10003",
                kernel_dir / "policy/feature.c": '[KSU_FEATURE_AVC_SPOOF] = "avc_spoof"',
                kernel_dir / "ksu_main.c": "ksu_avc_log_spoof_init();",
                self.work_dir / "common/fs/susfs.c": (
                    "DEFINE_STATIC_KEY_FALSE(susfs_is_avc_log_spoofing_enabled);"
                ),
            }
        for path, marker in checks.items():
            if not path.is_file():
                raise RuntimeError(f"AVC log spoofing 校验失败，缺少文件: {path}")
            if marker not in path.read_text():
                raise RuntimeError(f"AVC log spoofing 校验失败，{path} 缺少: {marker}")
        logger.info("AVC log spoofing 源码与后端均已就绪")

    def verify_susfs_integration(self):
        if not self.config.use_susfs:
            return
        logger.info("=== 校验 KernelSU 的 SUSFS 集成 ===")
        kconfig = self.work_dir / "KernelSU/kernel/Kconfig"
        if not kconfig.exists():
            logger.warning("未找到 KernelSU Kconfig: %s，跳过 SUSFS 集成校验", kconfig)
            return
        content = self._read(kconfig)
        if "config KSU_SUSFS" not in content:
            raise RuntimeError("KernelSU 缺少 SUSFS 集成，请改用 builtin 分支的提交")
        logger.info("KernelSU 源码包含 SUSFS 集成")

    def _fix_kernelsu_newer_kernels(self, ksu_dir: Optional[Path] = None):
        roots = [self.work_dir / "KernelSU/kernel", self.work_dir / "common/drivers/kernelsu"]
        if ksu_dir is not None:
            roots.insert(0, ksu_dir / "kernel")

        # 所有内核版本通用的 SukiSU <-> SUSFS 兼容保护（防止旧版 SUSFS 缺 CMD_SUSFS_SET_SUS_PATH_UID_FILTER）
        replacements = [
            (
                "supercall/supercall.c",
                "\t\tcase CMD_SUSFS_SET_SUS_PATH_UID_FILTER:\n"
                "\t\t\tsusfs_set_sus_path_uid_filter(arg);\n"
                "\t\t\treturn 0;\n",
                "#ifdef CMD_SUSFS_SET_SUS_PATH_UID_FILTER\n"
                "\t\tcase CMD_SUSFS_SET_SUS_PATH_UID_FILTER:\n"
                "\t\t\tsusfs_set_sus_path_uid_filter(arg);\n"
                "\t\t\treturn 0;\n"
                "#endif\n",
                "保护 CMD_SUSFS_SET_SUS_PATH_UID_FILTER 仅在 SUSFS 定义时编译",
            ),
            (
                "manager/pkg_observer.c",
                "#if defined(CONFIG_KSU_SUSFS_SUS_PATH) \n"
                "\t// Renew the sus path uid bitmap filter after packages.list changed\n"
                "\tsusfs_parse_sus_path_app_strings();\n",
                "#if defined(CONFIG_KSU_SUSFS_SUS_PATH) && defined(CMD_SUSFS_SET_SUS_PATH_UID_FILTER)\n"
                "\t// Renew the sus path uid bitmap filter after packages.list changed\n"
                "\tsusfs_parse_sus_path_app_strings();\n",
                "保护 pkg_observer.c 中 susfs_parse_sus_path_app_strings 调用",
            ),
            (
                "manager/pkg_observer.c",
                "#if defined(CONFIG_KSU_SUSFS_SUS_PATH)\n"
                "\t// Renew the sus path uid bitmap filter after packages.list changed\n"
                "\tsusfs_parse_sus_path_app_strings();\n",
                "#if defined(CONFIG_KSU_SUSFS_SUS_PATH) && defined(CMD_SUSFS_SET_SUS_PATH_UID_FILTER)\n"
                "\t// Renew the sus path uid bitmap filter after packages.list changed\n"
                "\tsusfs_parse_sus_path_app_strings();\n",
                "保护 pkg_observer.c 中 susfs_parse_sus_path_app_strings 调用",
            ),
            (
                "feature/selinux_hide.h",
                "\tif (mode == KSU_HIDE_QUERY_TRANS) {\n"
                "\t\thit |= ksu_hide_type_filter(&task, poison);\n"
                "\t} else if (mode == KSU_HIDE_QUERY_ACCESS) {\n"
                "\t\thit |= ksu_hide_rule_filter(&src, &tgt, poison);\n"
                "\t}\n",
                "\tif (mode == KSU_HIDE_QUERY_TRANS) {\n"
                "\t\thit |= ksu_hide_type_filter(&task, poison);\n"
                "\t}\n"
                "\t/*\n"
                "\t * Do not turn tracked rules on stock contexts into -EINVAL on\n"
                "\t * /sys/fs/selinux/access; SUSFS susfs_spoof_avd_allowed_rcu\n"
                "\t * restores the stock 6-column AVD bitmap with added bits\n"
                "\t * cleared and seqno=1, while custom types still return -EINVAL.\n"
                "\t */\n",
                "区分 tracked type 与 tracked rule：/access 对系统固有上下文规则不返回 -EINVAL",
            ),
            (
                "feature/selinux_hide.c",
                "\tif (!ksu_is_seccomp_enabled())\n\t\tgoto skip_destroy;\n",
                "",
                "移除 selinux_hide.c transaction_write 的 seccomp 前置条件（对齐官方 uid>=10000）",
            ),
            (
                "feature/selinux_hide.c",
                "\tif (!ksu_is_seccomp_enabled())\n\t\treturn ret;\n",
                "",
                "移除 selinux_hide.c validatetrans 的 seccomp 前置条件（对齐官方 uid>=10000）",
            ),
            (
                "feature/selinux_hide.c",
                "\tif (!ksu_is_seccomp_enabled())\n\t\tgoto orig_page;\n",
                "",
                "移除 selinux_hide.c status_open 的 seccomp 前置条件（对齐官方 uid>=10000）",
            ),
            (
                "feature/selinux_hide.c",
                "\tif (!ksu_is_seccomp_enabled())\n\t\treturn 0;\n",
                "",
                "移除 selinux_hide.c inline 钩子的 seccomp 前置条件（对齐官方 uid>=10000）",
            ),
            (
                "feature/selinux_hide_arm64.c",
                "\tif (!ksu_is_seccomp_enabled())\n\t\tgoto orig_page;\n",
                "",
                "移除 selinux_hide_arm64.c status_page 的 seccomp 前置条件（对齐官方 uid>=10000）",
            ),
            (
                "feature/selinux_hide_arm64.c",
                "\tif (!ksu_is_seccomp_enabled())\n\t\tgoto skip_destroy;\n",
                "",
                "移除 selinux_hide_arm64.c transaction_get 的 seccomp 前置条件（对齐官方 uid>=10000）",
            ),
            (
                "selinux/sepolicy.c",
                "#ifdef CONFIG_KSU_SUSFS\n"
                "extern int susfs_add_sus_avd_allowed_by_type(u32 s_type, u32 t_type, u32 c_type, u32 orig_avd_allowed);\n"
                "extern int susfs_add_sus_type(const char *secctx, u32 type_value);\n"
                "#endif // CONFIG_KSU_SUSFS\n",
                "#ifdef CONFIG_KSU_SUSFS\n"
                "extern int susfs_add_sus_avd_allowed_by_type(u32 s_type, u32 t_type, u32 c_type, u32 orig_avd_allowed);\n"
                "extern int susfs_add_sus_type(const char *secctx, u32 type_value);\n"
                "extern bool susfs_is_sus_type_rcu(u32 type_value);\n"
                "\n"
                "#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 4, 0)\n"
                "static u32 ksu_susfs_compute_effective_allowed(struct policydb *db,\n"
                "\t\t\t\t\t       u32 s_val, u32 t_val,\n"
                "\t\t\t\t\t       u16 c_val)\n"
                "{\n"
                "\tstruct ebitmap *sattr;\n"
                "\tstruct ebitmap *tattr;\n"
                "\tstruct ebitmap_node *snode, *tnode;\n"
                "\tunsigned int i, j;\n"
                "\tstruct avtab_key avkey;\n"
                "\tstruct avtab_node *avnode;\n"
                "\tu32 allowed = 0;\n"
                "\n"
                "\tif (!s_val || !t_val || s_val > db->p_types.nprim || t_val > db->p_types.nprim)\n"
                "\t\treturn 0;\n"
                "\tsattr = &db->type_attr_map_array[s_val - 1];\n"
                "\ttattr = &db->type_attr_map_array[t_val - 1];\n"
                "\tavkey.target_class = c_val;\n"
                "\tavkey.specified = AVTAB_ALLOWED;\n"
                "\tebitmap_for_each_positive_bit(sattr, snode, i) {\n"
                "\t\tavkey.source_type = i + 1;\n"
                "\t\tebitmap_for_each_positive_bit(tattr, tnode, j) {\n"
                "\t\t\tavkey.target_type = j + 1;\n"
                "\t\t\tavnode = avtab_search_node(&db->te_avtab, &avkey);\n"
                "\t\t\tif (avnode)\n"
                "\t\t\t\tallowed |= avnode->datum.u.data;\n"
                "\t\t}\n"
                "\t}\n"
                "\treturn allowed;\n"
                "}\n"
                "\n"
                "static void ksu_susfs_record_orig_avd(struct policydb *db,\n"
                "\t\t\t\t      struct type_datum *src,\n"
                "\t\t\t\t      struct type_datum *tgt,\n"
                "\t\t\t\t      struct class_datum *cls)\n"
                "{\n"
                "\tbool src_sus, tgt_sus;\n"
                "\tu32 orig_allowed;\n"
                "\n"
                "\trcu_read_lock();\n"
                "\tsrc_sus = susfs_is_sus_type_rcu(src->value);\n"
                "\ttgt_sus = susfs_is_sus_type_rcu(tgt->value);\n"
                "\trcu_read_unlock();\n"
                "\tif (src_sus || tgt_sus)\n"
                "\t\treturn;\n"
                "\n"
                "\tif (!src->attribute && !tgt->attribute) {\n"
                "\t\torig_allowed = ksu_susfs_compute_effective_allowed(\n"
                "\t\t\tdb, src->value, tgt->value, cls->value);\n"
                "\t\tsusfs_add_sus_avd_allowed_by_type(\n"
                "\t\t\tsrc->value, tgt->value, cls->value, orig_allowed);\n"
                "\t\treturn;\n"
                "\t}\n"
                "\n"
                "\tif (src->attribute && !tgt->attribute) {\n"
                "\t\tu32 idx;\n"
                "\t\tfor (idx = 0; idx < db->p_types.nprim; idx++) {\n"
                "\t\t\tstruct type_datum *td = db->type_val_to_struct[idx];\n"
                "\t\t\tif (!td || td->attribute)\n"
                "\t\t\t\tcontinue;\n"
                "\t\t\tif (!ebitmap_get_bit(&db->type_attr_map_array[idx], src->value - 1))\n"
                "\t\t\t\tcontinue;\n"
                "\t\t\trcu_read_lock();\n"
                "\t\t\tsrc_sus = susfs_is_sus_type_rcu(td->value);\n"
                "\t\t\trcu_read_unlock();\n"
                "\t\t\tif (src_sus)\n"
                "\t\t\t\tcontinue;\n"
                "\t\t\torig_allowed = ksu_susfs_compute_effective_allowed(\n"
                "\t\t\t\tdb, td->value, tgt->value, cls->value);\n"
                "\t\t\tsusfs_add_sus_avd_allowed_by_type(\n"
                "\t\t\t\ttd->value, tgt->value, cls->value, orig_allowed);\n"
                "\t\t}\n"
                "\t} else if (!src->attribute && tgt->attribute) {\n"
                "\t\tu32 idx;\n"
                "\t\tfor (idx = 0; idx < db->p_types.nprim; idx++) {\n"
                "\t\t\tstruct type_datum *td = db->type_val_to_struct[idx];\n"
                "\t\t\tif (!td || td->attribute)\n"
                "\t\t\t\tcontinue;\n"
                "\t\t\tif (!ebitmap_get_bit(&db->type_attr_map_array[idx], tgt->value - 1))\n"
                "\t\t\t\tcontinue;\n"
                "\t\t\trcu_read_lock();\n"
                "\t\t\ttgt_sus = susfs_is_sus_type_rcu(td->value);\n"
                "\t\t\trcu_read_unlock();\n"
                "\t\t\tif (tgt_sus)\n"
                "\t\t\t\tcontinue;\n"
                "\t\t\torig_allowed = ksu_susfs_compute_effective_allowed(\n"
                "\t\t\t\tdb, src->value, td->value, cls->value);\n"
                "\t\t\tsusfs_add_sus_avd_allowed_by_type(\n"
                "\t\t\t\tsrc->value, td->value, cls->value, orig_allowed);\n"
                "\t\t}\n"
                "\t}\n"
                "}\n"
                "#endif\n"
                "#endif // CONFIG_KSU_SUSFS\n",
                "sepolicy.c 添加完整 stock effective AVD 位图记录辅助函数（含属性继承）",
            ),
            (
                "selinux/sepolicy.c",
                "#ifdef CONFIG_KSU_SUSFS\n"
                "\t\t// track the allowed bits before inversion, SUSFS evades avc log\n"
                "\t\t// spoofing based on this per type/class bitmap\n"
                "\t\tsusfs_add_sus_avd_allowed_by_type(src->value, tgt->value, cls->value, node->datum.u.data);\n"
                "#endif // CONFIG_KSU_SUSFS\n",
                "#ifdef CONFIG_KSU_SUSFS\n"
                "\t\t// Only record stock AVTAB_ALLOWED effective bitmap (including\n"
                "\t\t// attribute-inherited permissions) before mutating an allow rule.\n"
                "\t\tif (effect == AVTAB_ALLOWED) {\n"
                "#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 4, 0)\n"
                "\t\t\tksu_susfs_record_orig_avd(db, src, tgt, cls);\n"
                "#else\n"
                "\t\t\tsusfs_add_sus_avd_allowed_by_type(src->value, tgt->value, cls->value, node->datum.u.data);\n"
                "#endif\n"
                "\t\t}\n"
                "#endif // CONFIG_KSU_SUSFS\n",
                "sepolicy.c 仅对 AVTAB_ALLOWED 记录完整 stock AVD 位图",
            ),
        ]

        if self.config.kernel_version in ("6.12", "6.18"):
            replacements.extend(
                [
                    (
                        "kbuild-config/cflags.mk",
                        "CFLAGS_core/init.o += -g0 -fno-unwind-tables",
                        "CFLAGS_core/init.o += -g -fno-unwind-tables",
                        "kbuild-config/cflags.mk 去掉 -g0，gendwarfksyms 需要 DWARF 调试信息",
                    ),
                    (
                        "Makefile",
                        "CFLAGS_ksu.o += -g0 -fno-unwind-tables",
                        "CFLAGS_ksu.o += -g -fno-unwind-tables",
                        "Makefile 去掉 -g0，gendwarfksyms 需要 DWARF 调试信息",
                    ),
                    (
                        "hook/lsm_hook.c",
                        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)\n'
                        '    security_add_hooks(ksu_hooks, ARRAY_SIZE(ksu_hooks), "ksu");',
                        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 8, 0)\n'
                        '    static const struct lsm_id ksu_lsmid = {\n'
                        '        .name = "ksu",\n'
                        '        .id = 912,\n'
                        '    };\n'
                        '    security_add_hooks(ksu_hooks, ARRAY_SIZE(ksu_hooks), &ksu_lsmid);\n'
                        '#elif LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)\n'
                        '    security_add_hooks(ksu_hooks, ARRAY_SIZE(ksu_hooks), "ksu");',
                        "适配 Linux 6.8+ security_add_hooks(const struct lsm_id *)",
                    ),
                ]
            )

        seen = set()
        for root in roots:
            if not root.exists():
                continue
            root_replacements = list(replacements)
            if (
                self.config.kernel_version in ("6.12", "6.18")
                and (root / "downstream/slow_avc_audit_defs.h").exists()
            ):
                root_replacements.extend(
                    [
                        (
                            "feature/selinux_hide.c",
                            "static bool ksu_selinux_hide_enabled __read_mostly = true;",
                            "bool ksu_selinux_hide_enabled __read_mostly = true;",
                            "导出 ksu_selinux_hide_enabled",
                        ),
                        (
                            "downstream/slow_avc_audit_defs.h",
                            "static bool ksu_selinux_hide_enabled;",
                            "extern bool ksu_selinux_hide_enabled;",
                            "slow_avc_audit_defs.h 改为 extern 声明",
                        ),
                    ]
                )
            for rel, old, new, desc in root_replacements:
                path = root / rel
                if not path.exists():
                    continue
                try:
                    resolved = path.resolve()
                except OSError:
                    resolved = path
                key = (resolved, old)
                if key in seen:
                    continue
                seen.add(key)
                content = self._read(path)
                if old not in content:
                    continue
                if old in new and new in content:
                    continue
                self._write(path, content.replace(old, new))
                logger.info("KernelSU 兼容: %s (%s)", desc, path)
                if rel == "hook/lsm_hook.c":
                    self._fix_lsm_count_for_legacy_ksu()

    def _fix_lsm_count_for_legacy_ksu(self):
        """Reserve an LSM slot in MAX_LSM_COUNT for legacy KSU using security_add_hooks."""
        if self.config.kernel_version not in ("6.12", "6.18"):
            return
        path = self.work_dir / "common/include/linux/lsm_count.h"
        if not path.exists():
            return
        content = self._read(path)
        if "KSU_LSM_ENABLED" in content:
            return
        macro_anchor = "#define __COUNT_LSMS("
        list_anchor = "\t\tIPE_ENABLED)"
        if macro_anchor not in content or list_anchor not in content:
            return
        ksu_macro = (
            "#ifdef CONFIG_KSU\n"
            "#define KSU_LSM_ENABLED 1,\n"
            "#else\n"
            "#define KSU_LSM_ENABLED\n"
            "#endif\n\n"
        )
        content = content.replace(macro_anchor, ksu_macro + macro_anchor, 1)
        content = content.replace(list_anchor, "\t\tIPE_ENABLED\t\t\\\n\t\tKSU_LSM_ENABLED)", 1)
        self._write(path, content)
        logger.info("lsm_count.h: 为旧版 KernelSU 预留 MAX_LSM_COUNT 槽位")

    def add_bbg(self):
        if not self.config.use_bbg:
            return
        logger.info("=== 添加 Baseband-guard ===")
        common_dir = self.work_dir / "common"
        if not common_dir.exists():
            return

        setup_path = common_dir / "bbg-setup.sh"
        if self._fetch(BBG_CONFIG["setup_script"], setup_path, required=False):
            self._run_cmd(f"bash {q(setup_path)}", cwd=common_dir)

        if self.config.kernel_version == "6.18":
            bbg_dir = common_dir / "security/baseband-guard"
            if bbg_dir.is_dir():
                self._run_vendor_script("bbg_618_compat.py", str(bbg_dir), cwd=common_dir)

        config_file = common_dir / "arch/arm64/configs/gki_defconfig"
        if config_file.exists() and "CONFIG_BBG=y" not in self._read(config_file):
            self._append(config_file, "CONFIG_BBG=y\n")

        kconfig_file = common_dir / "security/Kconfig"
        if kconfig_file.exists():
            content = self._read(kconfig_file)
            content = re.sub(
                r"(config LSM.*?)(default .*)(\n.*?help)",
                lambda m: m.group(1)
                + (
                    "lockdown,baseband_guard"
                    if "lockdown" in m.group(2) and "baseband_guard" not in m.group(2)
                    else m.group(2)
                )
                + m.group(3),
                content,
                flags=re.DOTALL,
            )
            self._write(kconfig_file, content)

    def apply_susfs_patches(self):
        if not self.config.use_susfs:
            logger.info("=== 未启用 SUSFS，跳过补丁 ===")
            return
        logger.info("=== 应用 SUSFS 补丁 ===")
        common_dir = self.work_dir / "common"
        patch_name = self.config.get_susfs_patch_filename()
        susfs_patch = self.susfs_dir / "kernel_patches" / patch_name
        if not susfs_patch.exists():
            branch = "内置"
            if (self.susfs_dir / ".git").exists():
                branch = (
                    self._git_output(["rev-parse", "--abbrev-ref", "HEAD"], self.susfs_dir)
                    or "未知"
                )
            raise RuntimeError(
                f"找不到 SUSFS 补丁: {patch_name}（{self.susfs_dir} 当前分支: {branch}）"
            )

        self._run_cmd(f"cp {q(susfs_patch)} {q(common_dir)}/", cwd=self.work_dir)
        for src, dst in [
            (self.susfs_dir / "kernel_patches/fs", common_dir / "fs"),
            (self.susfs_dir / "kernel_patches/include/linux", common_dir / "include/linux"),
        ]:
            if src.exists():
                self._run_cmd(f"cp -r {q(src)}/* {q(dst)}/", cwd=self.work_dir)

        patch_file = common_dir / patch_name
        version = f"{self.config.android_version}-{self.config.kernel_version}"
        sub_level = self.config.get_sub_level_int() or 999

        # 上游补丁的通用兼容修复
        self._run_vendor_script("susfs_guard_priority_helpers.py", "fs/susfs.c", cwd=common_dir)
        self._run_vendor_script(
            "susfs_restore_context.py", patch_name, str(common_dir), cwd=common_dir
        )

        # 兜底上下文适配（namespace.c / stat.c LTS / memory.c 6.18-lts）
        for rel_src, adapter, desc in (
            ("fs/namespace.c", adapt_namespace_context, "namespace 补丁"),
            ("fs/namespace.c", adapt_namespace_clone_mnt_t_flags, "fs/namespace.c clone_mnt mnt_t_flags 上下文"),
            ("fs/stat.c", adapt_stat_vfs_getattr_error_check, "fs/stat.c vfs_getattr 错误处理上下文"),
            ("mm/memory.c", adapt_memory_ptshare_gup, "mm/memory.c ptshare_get_user_page_vma_remote"),
        ):
            src_path = common_dir / rel_src
            if not src_path.is_file():
                continue
            original = patch_file.read_text(encoding="utf-8", errors="replace")
            adapted = adapter(original, src_path.read_text(encoding="utf-8", errors="replace"))
            if adapted != original:
                logger.info("适配 SUSFS %s：保留全部功能改动", desc)
                patch_file.write_text(adapted, encoding="utf-8")

        if version == "android16-6.12" and sub_level < 92:
            self._run_vendor_script(
                "apply_susfs_compat.py", str(common_dir), str(patch_file), cwd=common_dir
            )
        else:
            self._apply_patch(patch_file, common_dir, required=True)

        if version == "android17-6.18":
            self._run_vendor_script("susfs_618_task_mmu.py", str(common_dir), cwd=common_dir)
            self._run_vendor_script("susfs_618_compile_fixes.py", str(common_dir), cwd=common_dir)
            self._run_vendor_script("susfs_618_prototypes.py", str(common_dir), cwd=common_dir)

        self._run_vendor_script(
            "susfs_fdinfo_fanotify_arity.py", str(common_dir), cwd=common_dir
        )
        self._fix_susfs_selinux_hide(common_dir)

    def _fix_susfs_selinux_hide(self, common_dir: Path):
        """Fix SUSFS selinux_hide: exact type_value check in SUS_TYPE_HLIST & seqno=1 in susfs_sel_write_access."""
        susfs_c = common_dir / "fs/susfs.c"
        if susfs_c.is_file():
            content = self._read(susfs_c)
            old_block = (
                "struct st_susfs_sus_type_hlist {\n"
                "\tstruct hlist_node                       node;\n"
                "};\n"
                "\n"
                "int susfs_add_sus_type(const char *secctx, u32 type_value) {\n"
                "\tstruct st_susfs_sus_type_hlist *new_entry, *tmp_entry;\n"
                "\tstruct hlist_node *tmp_hlist_node;\n"
                "\tint err = 0;\n"
                "\n"
                "\tmutex_lock(&susfs_mutex_lock_sus_type);\n"
                "\thash_for_each_possible_safe(SUS_TYPE_HLIST, tmp_entry, tmp_hlist_node, node, type_value) {\n"
                "\t\tSUSFS_LOGE(\"secctx '%s', type_value '%u', was added before already\\n\",\n"
                "\t\t\tsecctx, type_value);\n"
                "\t\terr = -EINVAL;\n"
                "\t\tgoto unlock;\n"
                "\t}\n"
                "\n"
                "\tnew_entry = kzalloc(sizeof(struct st_susfs_sus_type_hlist), GFP_KERNEL);\n"
                "\tif (!new_entry) {\n"
                "\t\terr = -ENOMEM;\n"
                "\t\tgoto unlock;\n"
                "\t}\n"
                "\n"
                "\thash_add_rcu(SUS_TYPE_HLIST, &new_entry->node, type_value);\n"
                "\tSUSFS_LOGI(\"secctx '%s', type '%u', has been added to SUS_TYPE_HLIST\\n\",\n"
                "\t\t\t\t\tsecctx, type_value);\n"
                "unlock:\n"
                "\tmutex_unlock(&susfs_mutex_lock_sus_type);\n"
                "\treturn err;\n"
                "}\n"
                "\n"
                "bool susfs_is_sus_type_rcu(u32 type_value) {\n"
                "\tstruct st_susfs_sus_type_hlist *entry = NULL;\n"
                "\n"
                "\thash_for_each_possible_rcu(SUS_TYPE_HLIST, entry, node, type_value) {\n"
                "\t\treturn true;\n"
                "\t}\n"
                "\treturn false;\n"
                "}"
            )
            new_block = (
                "struct st_susfs_sus_type_hlist {\n"
                "\tu32                                     type_value;\n"
                "\tstruct hlist_node                       node;\n"
                "};\n"
                "\n"
                "int susfs_add_sus_type(const char *secctx, u32 type_value) {\n"
                "\tstruct st_susfs_sus_type_hlist *new_entry, *tmp_entry;\n"
                "\tstruct hlist_node *tmp_hlist_node;\n"
                "\tint err = 0;\n"
                "\n"
                "\tmutex_lock(&susfs_mutex_lock_sus_type);\n"
                "\thash_for_each_possible_safe(SUS_TYPE_HLIST, tmp_entry, tmp_hlist_node, node, type_value) {\n"
                "\t\tif (tmp_entry->type_value == type_value) {\n"
                "\t\t\tSUSFS_LOGE(\"secctx '%s', type_value '%u', was added before already\\n\",\n"
                "\t\t\t\tsecctx, type_value);\n"
                "\t\t\terr = -EINVAL;\n"
                "\t\t\tgoto unlock;\n"
                "\t\t}\n"
                "\t}\n"
                "\n"
                "\tnew_entry = kzalloc(sizeof(struct st_susfs_sus_type_hlist), GFP_KERNEL);\n"
                "\tif (!new_entry) {\n"
                "\t\terr = -ENOMEM;\n"
                "\t\tgoto unlock;\n"
                "\t}\n"
                "\tnew_entry->type_value = type_value;\n"
                "\n"
                "\thash_add_rcu(SUS_TYPE_HLIST, &new_entry->node, type_value);\n"
                "\tSUSFS_LOGI(\"secctx '%s', type '%u', has been added to SUS_TYPE_HLIST\\n\",\n"
                "\t\t\t\t\tsecctx, type_value);\n"
                "unlock:\n"
                "\tmutex_unlock(&susfs_mutex_lock_sus_type);\n"
                "\treturn err;\n"
                "}\n"
                "\n"
                "bool susfs_is_sus_type_rcu(u32 type_value) {\n"
                "\tstruct st_susfs_sus_type_hlist *entry = NULL;\n"
                "\n"
                "\thash_for_each_possible_rcu(SUS_TYPE_HLIST, entry, node, type_value) {\n"
                "\t\tif (entry->type_value == type_value)\n"
                "\t\t\treturn true;\n"
                "\t}\n"
                "\treturn false;\n"
                "}"
            )
            if old_block in content:
                self._write(susfs_c, content.replace(old_block, new_block, 1))
                logger.info("SUSFS selinux_hide: 修复 SUS_TYPE_HLIST 哈希桶碰撞误判 (%s)", susfs_c)

        selinuxfs_c = common_dir / "security/selinux/selinuxfs.c"
        if selinuxfs_c.is_file():
            content = self._read(selinuxfs_c)
            pattern = re.compile(
                r"(\tsusfs_security_compute_av_user\([^;\n]+&avd\);\n)(?!\tavd\.seqno = 1;\n)"
            )
            updated, count = pattern.subn(r"\1\tavd.seqno = 1;\n", content, count=1)
            if count:
                self._write(selinuxfs_c, updated)
                logger.info("SUSFS selinux_hide: susfs_sel_write_access 固定 avd.seqno = 1 (%s)", selinuxfs_c)

        hooks_c = common_dir / "security/selinux/hooks.c"
        if hooks_c.is_file():
            content = self._read(hooks_c)
            changed = False

            # 1) handle_selinux_setprocattr: 覆盖 exec/fscreate/keycreate/sockcreate/current 全部属性
            procattr_old = (
                "\tif ((likely(!strcmp(name, \"current\") &&\n"
                "\t\t\t\tcurrent_uid().val >= 10000 &&\n"
                "\t\t\t\tksu_selinux_hide_running)))"
            )
            procattr_new = "\tif (likely(current_uid().val >= 10000 && ksu_selinux_hide_running))"
            if procattr_old in content:
                content = content.replace(procattr_old, procattr_new, 1)
                changed = True
                logger.info("SUSFS selinux_hide: handle_selinux_setprocattr 放开全部 procattr 属性 (%s)", hooks_c)

            # 2) selinux_inode_setxattr: 对 uid>=10000 走 susfs_security_context_to_sid（对齐官方 KernelSU）
            setxattr_fn_re = re.compile(
                r"(static int selinux_inode_setxattr\([^)]*\)\n\{.*?\n\})",
                flags=re.DOTALL,
            )
            m_setxattr = setxattr_fn_re.search(content)
            if m_setxattr and "susfs_security_context_to_sid(" not in m_setxattr.group(1):
                fn_body = m_setxattr.group(1)
                ctx_call_re = re.compile(
                    r"(\trc = )security_context_to_sid(\([^;]*?&newsid[^;]*?\);)",
                    flags=re.DOTALL,
                )
                patched_body, n_sub = ctx_call_re.subn(
                    r"#ifdef CONFIG_KSU_SUSFS\n"
                    r"\tif (likely(current_uid().val >= 10000 && ksu_selinux_hide_running))\n"
                    r"\t\trc = susfs_security_context_to_sid\2\n"
                    r"\telse\n"
                    r"#endif\n"
                    r"\t\trc = security_context_to_sid\2",
                    fn_body,
                    count=1,
                )
                if n_sub:
                    content = (
                        content[: m_setxattr.start()]
                        + patched_body
                        + content[m_setxattr.end() :]
                    )
                    changed = True
                    logger.info("SUSFS selinux_hide: selinux_inode_setxattr 接入 susfs_security_context_to_sid (%s)", hooks_c)

            # 3) Linux 6.8+ selinux_setselfattr (lsm_set_self_attr syscall): 同样分流到 susfs_selinux_lsm_setattr
            m_decl = re.search(r"^(static int susfs_selinux_lsm_setattr\([^)\n]+\))", content, flags=re.MULTILINE)
            if m_decl:
                setself_re = re.compile(
                    r"(static int selinux_setselfattr\([^)]*\)\n\{.*?\n\})",
                    flags=re.DOTALL,
                )
                m_setself = setself_re.search(content)
                if m_setself and "susfs_selinux_lsm_setattr(" not in m_setself.group(1):
                    fn_body = m_setself.group(1)
                    lsm_call_re = re.compile(
                        r"(\treturn )selinux_lsm_setattr(\([^;]*?\);)",
                        flags=re.DOTALL,
                    )
                    patched_body, n_sub = lsm_call_re.subn(
                        r"#ifdef CONFIG_KSU_SUSFS\n"
                        r"\tif (likely(current_uid().val >= 10000 && ksu_selinux_hide_running))\n"
                        r"\t\treturn susfs_selinux_lsm_setattr\2\n"
                        r"#endif\n"
                        r"\treturn selinux_lsm_setattr\2",
                        fn_body,
                        count=1,
                    )
                    if n_sub:
                        fwd = f"#ifdef CONFIG_KSU_SUSFS\n{m_decl.group(1)};\n#endif\n"
                        content = (
                            content[: m_setself.start()]
                            + fwd
                            + patched_body
                            + content[m_setself.end() :]
                        )
                        changed = True
                        logger.info("SUSFS selinux_hide: selinux_setselfattr 接入 susfs_selinux_lsm_setattr (%s)", hooks_c)

            if changed:
                self._write(hooks_c, content)

    def apply_sukisu_patches(self):
        logger.info("=== 应用 SukiSU 附加补丁 ===")
        common_dir = self.work_dir / "common"
        hooks_patch = self.sukisu_patch_dir / "69_hide_stuff.patch"
        if not hooks_patch.exists():
            return
        local_patch = common_dir / "69_hide_stuff.patch"
        shutil.copy2(hooks_patch, local_patch)
        # 仅在零 fuzz 干净命中时应用，不匹配则安全跳过
        self._apply_patch(local_patch, common_dir, required=False, fuzz=0)

    def apply_zram_patches(self):
        if not self.config.use_zram:
            return
        logger.info("=== 应用 ZRAM (LZ4KD) 补丁 ===")
        common_dir = self.work_dir / "common"
        for src, dst in [
            (self.sukisu_patch_dir / "other/zram/lz4k/include/linux", common_dir / "include/linux"),
            (self.sukisu_patch_dir / "other/zram/lz4k/lib", common_dir / "lib"),
            (self.sukisu_patch_dir / "other/zram/lz4k/crypto", common_dir / "crypto"),
            (self.sukisu_patch_dir / "other/zram/lz4k_oplus", common_dir / "lib"),
        ]:
            if src.exists():
                self._run_cmd(f"cp -r {q(src)}/* {q(dst)}/", cwd=self.work_dir)

        zram_patch_dir = self.sukisu_patch_dir / f"other/zram/zram_patch/{self.config.kernel_version}"
        for patch in ("lz4kd.patch", "lz4k_oplus.patch"):
            patch_path = zram_patch_dir / patch
            if patch_path.exists():
                self._apply_patch(patch_path, common_dir, required=False)

    def apply_task_mmu_fixes(self):
        logger.info("=== 应用 task_mmu.c 修复 ===")
        common_dir = self.work_dir / "common"
        task_mmu = common_dir / "fs/proc/task_mmu.c"
        if not task_mmu.exists():
            return

        content = self._read(task_mmu)

        if "VMA_PAD_START" in content and "#define VMA_PAD_START" not in content:
            logger.info("检测到 VMA_PAD_START 未定义，正在添加宏定义...")
            lines = content.split("\n")
            new_lines = []
            inserted = False
            for line in lines:
                new_lines.append(line)
                if not inserted and line.strip().startswith("#include <linux/pkeys.h>"):
                    new_lines.extend([
                        "",
                        "// VMA_PAD_START fix for SUSFS",
                        "#ifndef VMA_PAD_START",
                        "#define VMA_PAD_START(vma) ((vma)->vm_end)",
                        "#endif",
                    ])
                    inserted = True
            if inserted:
                content = "\n".join(new_lines)
                logger.info("已添加 VMA_PAD_START 宏定义")

        if "struct dentry *dentry;" in content:
            content = content.replace("struct dentry *dentry;", "struct dentry *dentry = NULL;")
            logger.info("已修复 dentry 未初始化问题")

        self._write(task_mmu, content)

        fb = f"{self.config.android_version}-{self.config.kernel_version}"
        if fb == "android15-6.6" and "unsigned int nr_subpages" not in content:
            self._fix_base_c_header()
        elif fb == "android14-6.1" and "if (!vma_pages(vma))" not in content:
            self._fix_base_c_header()
            content = self._read(task_mmu)
            if "goto show_pad;" in content:
                self._write(task_mmu, content.replace("goto show_pad;", "return 0;"))
        elif fb in ("android12-5.10", "android13-5.10", "android13-5.15") and "if (!vma_pages(vma))" not in content:
            content = self._read(task_mmu)
            if "goto show_pad;" in content:
                self._write(task_mmu, content.replace("goto show_pad;", "return 0;"))

    def _fix_base_c_header(self):
        base_c = self.work_dir / "common/fs/proc/base.c"
        if not base_c.exists():
            return
        content = self._read(base_c)
        if "#include <linux/dma-buf.h>" not in content:
            content = content.replace(
                "#include <linux/cpufreq_times.h>",
                "#include <linux/cpufreq_times.h>\n#include <linux/dma-buf.h>",
            )
            self._write(base_c, content)

    # ------------------------------------------------------------------
    # 内核配置
    # ------------------------------------------------------------------

    def _ksu_kconfigs(self) -> list:
        return [
            self.work_dir / "common/drivers/kernelsu/Kconfig",
            self.work_dir / "KernelSU/kernel/Kconfig",
        ]

    def _ksu_supports_inline_hook(self) -> bool:
        return any(
            path.exists() and "config KSU_SUSFS_INLINE_HOOK" in self._read(path)
            for path in self._ksu_kconfigs()
        )

    def _ksu_supports_branch_link_hook(self) -> bool:
        return any(
            path.exists() and "config KSU_HACK_ARM64_BRANCH_LINK" in self._read(path)
            for path in self._ksu_kconfigs()
        )

    def _kernel_config_template(self) -> str:
        parts = [
            self.KSU_CONFIG,
            f"CONFIG_KPM={'y' if self.config.kpm_effective else 'n'}\n",
            self.TMPFS_CONFIG,
            self.NETWORK_CONFIG,
            self.BBR_CONFIG,
        ]
        if self.config.use_susfs:
            susfs = self.SUSFS_CONFIG
            if not self._ksu_supports_inline_hook():
                susfs = susfs.replace("CONFIG_KSU_SUSFS_INLINE_HOOK=y\n", "")
            parts.append(susfs)
        return "".join(parts)

    def configure_kernel(self):
        logger.info("=== 配置内核 ===")
        config_file = self.work_dir / "common/arch/arm64/configs/gki_defconfig"
        if not config_file.exists():
            logger.warning("配置文件不存在: %s", config_file)
            return

        self._append(config_file, self._kernel_config_template())
        if self.config.use_susfs:
            self._append(config_file, "CONFIG_KSU_SUSFS_SUS_PATH=y\n")
        else:
            if not self._ksu_supports_branch_link_hook():
                raise RuntimeError(
                    "当前 SukiSU 分支没有 CONFIG_KSU_HACK_ARM64_BRANCH_LINK，"
                    "无法在不打 SUSFS 补丁时获得 root；请使用 builtin 分支"
                )
            logger.info("无 SUSFS 构建：使用 CONFIG_KSU_HACK_ARM64_BRANCH_LINK 钩子")
            self._append(config_file, "CONFIG_KSU_SUSFS=n\n")
            self._append(config_file, "CONFIG_KSU_HACK_ARM64_BRANCH_LINK=y\n")

        if self.config.use_zram:
            self._configure_zram()
            self._configure_bazel()

        if self.config.set_default_bbr:
            self._append(config_file, "CONFIG_DEFAULT_BBR=y\n")

        build_config = self.work_dir / "common/build.config.gki"
        if build_config.exists():
            content = self._read(build_config)
            self._write(build_config, content.replace("check_defconfig", ""))

    def _configure_zram(self):
        config_file = self.work_dir / "common/arch/arm64/configs/gki_defconfig"
        if self.config.kernel_version == "5.10":
            self._append(config_file, self.ZRAM_CONFIG_5_10)
        else:
            content = self._read(config_file)
            self._write(config_file, content.replace("CONFIG_ZRAM=m", "CONFIG_ZRAM=y"))
            self._append(config_file, "CONFIG_ZSMALLOC=y\n")
        self._append(config_file, self.ZRAM_CONFIG_COMMON)

    def _configure_bazel(self):
        modules_bzl = self.work_dir / "common/modules.bzl"
        if modules_bzl.exists():
            content = self._read(modules_bzl)
            modified = False
            for old in (
                '"drivers/block/zram/zram.ko",\n',
                '"drivers/block/zram/zram.ko",',
                '"mm/zsmalloc.ko",\n',
                '"mm/zsmalloc.ko",',
            ):
                if old in content:
                    content = content.replace(old, "")
                    modified = True
            if modified:
                self._write(modules_bzl, content)
        self._append(
            self.work_dir / "common/arch/arm64/configs/gki_defconfig",
            "CONFIG_MODULE_SIG_FORCE=n\n",
        )

    def configure_kernel_name(self):
        logger.info("=== 配置内核名称 ===")
        max_custom_len = 48
        safe_custom_version = ""
        if self.config.custom_version:
            safe_custom_version = self.config.custom_version.rstrip("-")[:max_custom_len]

        setlocalversion = self.work_dir / "common/scripts/setlocalversion"
        if setlocalversion.exists():
            content = self._read(setlocalversion)
            if safe_custom_version:
                if self.config.kernel_version in ("6.12", "6.18"):
                    kernel_string = (
                        f"{self.config.kernel_version}.{self.config.sub_level}-"
                        f"{self.config.android_version}-{safe_custom_version}"
                    )
                    lines = content.rstrip("\n").split("\n")
                    if lines:
                        lines[-1] = f'echo "{kernel_string}"'
                    content = "\n".join(lines) + "\n"
                else:
                    lines = content.split("\n")
                    for i, line in enumerate(lines):
                        if 'echo "$res"' in line and not line.strip().startswith("#"):
                            lines[i] = f'\techo "{safe_custom_version}$res"'
                            break
                    content = "\n".join(lines)
            content = content.replace("-dirty", "")
            self._write(setlocalversion, content)

        current_time = datetime.now(timezone.utc).strftime("%a %b %d %H:%M:%S UTC %Y")
        mkcompile_h = self.work_dir / "common/scripts/mkcompile_h"
        if mkcompile_h.exists():
            content = self._read(mkcompile_h)
            content = content.replace(
                'UTS_VERSION="$(echo $UTS_VERSION $CONFIG_FLAGS $TIMESTAMP | cut -b -$UTS_LEN)"',
                f'UTS_VERSION="#1 SMP PREEMPT {current_time}"',
            )
            self._write(mkcompile_h, content)

        if self.config.kernel_version in ("6.1", "6.6", "6.12", "6.18"):
            init_makefile = self.work_dir / "common/init/Makefile"
            if init_makefile.exists():
                content = self._read(init_makefile)
                content = content.replace(
                    '$(preempt-flag-y) "$(build-timestamp)"',
                    f'$(preempt-flag-y) "{current_time}"',
                )
                self._write(init_makefile, content)

        if not (self.work_dir / "build/build.sh").exists():
            self._configure_kleaf_name(safe_custom_version)

    def _disable_kleaf_defconfig_check(self, target: str = "kernel_aarch64"):
        bazel_build = self.work_dir / "common/BUILD.bazel"
        if not bazel_build.exists():
            return

        lines = self._read(bazel_build).split("\n")
        name_re = re.compile(rf'^\s*name\s*=\s*"{re.escape(target)}",?\s*$')
        start = next((i for i, line in enumerate(lines) if name_re.match(line)), None)
        if start is None:
            logger.warning("BUILD.bazel 未找到 target %s，跳过 check_defconfig", target)
            return
        end = next(
            (
                i
                for i in range(start + 1, len(lines))
                if lines[i].strip() == ")" and not lines[i][:1].isspace()
            ),
            len(lines),
        )
        if any('check_defconfig = "disabled"' in line for line in lines[start:end]):
            return

        lines.insert(start + 1, '    check_defconfig = "disabled",')
        self._write(bazel_build, "\n".join(lines))
        logger.info("已禁用 %s 的 check_defconfig 校验", target)

    def _configure_kleaf_name(self, safe_custom_version: str):
        self._disable_kleaf_defconfig_check()

        bazel_build = self.work_dir / "common/BUILD.bazel"
        if bazel_build.exists():
            content = self._read(bazel_build)
            content = "\n".join(
                line
                for line in content.split("\n")
                if '"protected_exports_list"' not in line
                and "protected_module_names_list" not in line
            )
            self._write(bazel_build, content)

        modules_bzl = self.work_dir / "common/modules.bzl"
        if modules_bzl.exists():
            content = self._read(modules_bzl)
            content = re.sub(
                r"^protected_modules = \[.*\]$",
                "protected_modules = []",
                content,
                flags=re.MULTILINE,
            )
            self._write(modules_bzl, content)

        abi_path = self.work_dir / "common/android/abi_gki_protected_exports_aarch64"
        if abi_path.exists():
            try:
                if abi_path.is_dir():
                    shutil.rmtree(abi_path)
                else:
                    abi_path.unlink()
            except OSError:
                pass

        stamp_bzl = self.work_dir / "build/kernel/kleaf/impl/stamp.bzl"
        if stamp_bzl.exists():
            content = self._read(stamp_bzl)
            self._write(stamp_bzl, content.replace("-maybe-dirty", ""))

        if safe_custom_version:
            config_file = self.work_dir / "common/arch/arm64/configs/gki_defconfig"
            if config_file.exists():
                content = self._read(config_file)
                content = re.sub(
                    r'^CONFIG_LOCALVERSION=".*"$',
                    f'CONFIG_LOCALVERSION="{safe_custom_version}"',
                    content,
                    flags=re.MULTILINE,
                )
                self._write(config_file, content)
            else:
                logger.warning("配置文件不存在，跳过 custom_version 设置: %s", config_file)

    def show_kernel_config(self):
        logger.info("=== 显示内核配置列表 ===")
        config_file = self.work_dir / "common/arch/arm64/configs/gki_defconfig"
        if not config_file.exists():
            logger.warning("配置文件不存在: %s", config_file)
            return

        config_lines = list(
            dict.fromkeys(
                line.strip()
                for line in self._read(config_file).splitlines()
                if line.strip().startswith("CONFIG_")
            )
        )

        def is_ksu(line: str) -> bool:
            return line.startswith("CONFIG_KSU") and not line.startswith("CONFIG_KSU_SUSFS")

        key_configs = (
            ("KernelSU", is_ksu),
            ("KPM", lambda c: c.startswith("CONFIG_KPM")),
            ("SUSFS", lambda c: c.startswith("CONFIG_KSU_SUSFS")),
            ("Baseband-guard", lambda c: c.startswith("CONFIG_BBG")),
            ("BBR", lambda c: c.startswith("CONFIG_TCP_CONG_BBR") or c.startswith("CONFIG_DEFAULT_BBR")),
            ("ZRAM", lambda c: c.startswith("CONFIG_ZRAM")),
        )
        logger.info("关键配置状态:")
        for name, matches in key_configs:
            found = [c for c in config_lines if matches(c)]
            enabled = any(c.endswith("=y") for c in found)
            status = "已启用" if enabled else "已关闭" if found else "未配置"
            logger.info("  [%s] %s", status, name)
            for item in sorted(found):
                logger.info("      -> %s", item)

        if self.config.use_zram:
            zram_configs = [
                c
                for c in config_lines
                if any(x in c for x in ("ZRAM", "ZSMALLOC", "LZ4", "LZ4KD", "CRYPTO_LZ4", "MODULE_SIG"))
            ]
            if zram_configs:
                logger.info("ZRAM 相关配置:")
                for item in sorted(zram_configs):
                    logger.info("  -> %s", item)
        logger.info("-" * 60)

    # ------------------------------------------------------------------
    # 编译与产物
    # ------------------------------------------------------------------

    def build_kernel(self) -> bool:
        logger.info("=== 开始编译内核 ===")
        self._fix_kallsyms_on_each_symbol()
        self._fix_kernelsu_newer_kernels()
        build_config = self.work_dir / "common/build.config.gki.aarch64"
        if build_config.exists():
            content = self._read(build_config)
            content = content.replace("BUILD_SYSTEM_DLKM=1", "BUILD_SYSTEM_DLKM=0")
            lines = [
                line
                for line in content.split("\n")
                if "MODULES_ORDER=android/gki_aarch64_modules" not in line
                and "KMI_SYMBOL_LIST_STRICT_MODE" not in line
            ]
            self._write(build_config, "\n".join(lines))

        build_log = self._build_log_path()
        logger.info("构建日志: %s", build_log)
        try:
            if (self.work_dir / "build/build.sh").exists():
                if self.config.page_size == "16k":
                    raise RuntimeError("16k page size 仅支持 Kleaf/Bazel 构建")
                logger.info("使用旧版构建方式...")
                result = self._run(
                    'LTO=thin BUILD_CONFIG=common/build.config.gki.aarch64 '
                    'build/build.sh CC="/usr/bin/ccache clang"',
                    cwd=self.work_dir,
                    check=False,
                    log_file=build_log,
                )
            else:
                logger.info("使用 Bazel 构建方式...")
                disk_cache = Path.home() / ".cache/bazel"
                kernel_version = self.config.kernel_version
                page_flag = " --page_size=16k" if self.config.page_size == "16k" else ""
                if kernel_version == "6.18":
                    target = "//common:kernel_aarch64"
                    lto_flag = ""
                elif kernel_version == "6.12":
                    target = "//common:kernel_aarch64/Image"
                    lto_flag = ""
                elif self.config.page_size == "16k":
                    target = "//common:kernel_aarch64/Image"
                    lto_flag = ""
                else:
                    target = "//common:kernel_aarch64_dist"
                    lto_flag = " --lto=thin"
                self._disable_kleaf_defconfig_check()
                result = self._run(
                    f"tools/bazel build --disk_cache={q(disk_cache)} --config=fast"
                    f"{lto_flag}{page_flag} {target}",
                    cwd=self.work_dir,
                    check=False,
                    log_file=build_log,
                )
        except Exception as e:
            logger.error("编译过程出错: %s", e)
            return False

        if result.returncode == 0:
            logger.info("=== 内核编译成功 ===")
            return True
        logger.error("内核编译失败 (exit %s)", result.returncode)
        return False

    def _find_built_kernel_config(self) -> Optional[Path]:
        candidates = [
            self.work_dir / "bazel-bin/common/kernel_aarch64_config/out_dir/.config",
            self.work_dir / f"out/{self.config.android_version}-{self.config.kernel_version}/common/.config",
            self.work_dir / f"out/{self.config.android_version}-{self.config.kernel_version}/dist/.config",
            self.work_dir / f"out/{self.config.android_version}-{self.config.kernel_version}/.config",
        ]
        config_file = next((p for p in candidates if p.is_file()), None)
        if config_file is None:
            config_file = next(self.work_dir.glob("bazel-bin/common/**/out_dir/.config"), None)
        if config_file is None:
            config_file = next(self.work_dir.glob("out/**/.config"), None)
        return config_file

    def verify_kernel_config(self):
        """确认最终 .config 里的关键配置没有丢失。"""
        config_file = self._find_built_kernel_config()
        if config_file is None:
            logger.warning("未找到生成的 .config，跳过配置校验")
            return

        lines = set(self._read(config_file).splitlines())
        if self.config.use_susfs:
            required = ["CONFIG_KSU=y", "CONFIG_KSU_SUSFS=y"]
            if self._ksu_supports_inline_hook():
                required.append("CONFIG_KSU_SUSFS_INLINE_HOOK=y")
        else:
            required = ["CONFIG_KSU=y", "CONFIG_KSU_HACK_ARM64_BRANCH_LINK=y"]
        if self.config.kpm_effective:
            required.append("CONFIG_KPM=y")

        missing = [name for name in required if name not in lines]
        if missing:
            raise RuntimeError(f"最终 .config 缺少 {', '.join(missing)}: {config_file}")

        if self.config.page_size == "4k" and "CONFIG_ARM64_4K_PAGES=y" not in lines:
            raise RuntimeError(f"4k page size 未生效: {config_file}")
        if self.config.page_size == "16k" and "CONFIG_ARM64_16K_PAGES=y" not in lines:
            raise RuntimeError(f"16k page size 未生效: {config_file}")
        logger.info("配置校验通过: %s", config_file)

    def _fetch_kpm_file(self, source: str, dest: Path, label: str):
        if source.startswith("https://"):
            if dest.is_symlink() or dest.exists():
                dest.unlink()
            self._run_cmd(
                f"curl -fLSs --retry 3 --connect-timeout 20 {q(source)} -o {q(dest)}",
                cwd=dest.parent,
            )
            return
        src_path = Path(source)
        if not src_path.is_file():
            raise RuntimeError(f"找不到本地 {label} 文件: {src_path}")
        if src_path.resolve() != dest.resolve():
            if dest.is_symlink() or dest.exists():
                dest.unlink()
            shutil.copyfile(src_path, dest)

    @staticmethod
    def _extract_kpimg_version(patch_info: str) -> Optional[str]:
        in_kpimg = False
        fallback = None
        for raw_line in patch_info.splitlines():
            line = raw_line.strip()
            if line.startswith("[") and line.endswith("]"):
                in_kpimg = line.lower() == "[kpimg]"
                continue
            if line.startswith("version="):
                val = line.split("=", 1)[1].strip()
                if in_kpimg:
                    return val
                if fallback is None:
                    fallback = val
        return fallback

    def _inspect_patched_image(self, image_dir: Path, image_name: str = "oImage") -> str:
        quoted = q(image_name)
        res = self._run_cmd(
            f"./kptools-linux -l --show-secrets -i {quoted}",
            cwd=image_dir,
            check=False,
            capture_output=True,
        )
        if res.returncode == 0 and res.stdout:
            return res.stdout
        return self._run_cmd(
            f"./kptools-linux -l -i {quoted}",
            cwd=image_dir,
            capture_output=True,
        ).stdout

    def patch_kpm_image(self):
        if not self.config.kpm_effective:
            return
        logger.info("=== 修补 Image 文件 (KPM) ===")

        if self.config.android_version in ("android12", "android13"):
            image_dir = self.work_dir / f"out/{self.config.android_version}-{self.config.kernel_version}/dist"
            kernel_config = self.work_dir / f"out/{self.config.android_version}-{self.config.kernel_version}/common/.config"
            if not kernel_config.is_file() or "CONFIG_KPM=y" not in kernel_config.read_text().splitlines():
                raise RuntimeError(f"已请求 KPM，但实际内核配置未启用 CONFIG_KPM=y: {kernel_config}")
        else:
            image_dir = self.work_dir / "bazel-bin/common/kernel_aarch64"
            kernel_config = self._find_built_kernel_config()
            if kernel_config is not None and "CONFIG_KPM=y" not in self._read(kernel_config).splitlines():
                raise RuntimeError(f"已请求 KPM，但实际内核配置未启用 CONFIG_KPM=y: {kernel_config}")

        if not image_dir.exists():
            raise RuntimeError(f"找不到 KPM 待修补镜像目录: {image_dir}")
        if not (image_dir / "Image").exists():
            raise RuntimeError(f"找不到待修补内核 Image: {image_dir / 'Image'}")
        if not os.access(image_dir, os.W_OK):
            os.chmod(image_dir, image_dir.stat().st_mode | 0o200)

        kpm_tools_source = self.config.resolve_kpm_tools_url()
        kpm_image_source = self.config.resolve_kpm_image_url()
        expected_sha256 = self.config.resolve_kpm_image_sha256()
        expected_versions = self.config.resolve_kpm_expected_versions()

        logger.info("KPM 工具来源: %s", kpm_tools_source)
        logger.info("KPM payload 来源: %s", kpm_image_source)

        kptools = image_dir / "kptools-linux"
        kpimg = image_dir / "kpimg"
        self._fetch_kpm_file(kpm_tools_source, kptools, "kptools-linux")
        self._fetch_kpm_file(kpm_image_source, kpimg, "kpimg")
        os.chmod(kptools, 0o755)

        kpimg_bytes = kpimg.read_bytes()
        kpimg_sha256 = hashlib.sha256(kpimg_bytes).hexdigest()
        if expected_sha256:
            if kpimg_sha256 != expected_sha256:
                raise RuntimeError(
                    f"KPM payload SHA-256 校验失败: expected={expected_sha256}, observed={kpimg_sha256}"
                )
            logger.info("KPM payload SHA-256 校验通过: %s", kpimg_sha256)
        else:
            logger.info("未设置 KPM payload SHA-256，跳过校验 (observed=%s)", kpimg_sha256)

        if len(kpimg_bytes) < 65536 or kpimg_bytes[:2] != b"KP":
            raise RuntimeError(f"KPM payload 不完整: {kpimg}")

        self._run_cmd("./kptools-linux -p -i Image -k kpimg -o oImage", cwd=image_dir)
        patched_image = image_dir / "oImage"
        if not patched_image.is_file() or patched_image.stat().st_size == 0:
            raise RuntimeError(f"KPM 修补没有生成 oImage: {patched_image}")

        patch_info = self._inspect_patched_image(image_dir, "oImage")
        observed_version = self._extract_kpimg_version(patch_info)
        normalized_version = normalize_kpm_version(observed_version) if observed_version else ""
        superkey_matches = re.findall(r"^superkey=(.*)$", patch_info, re.MULTILINE)
        has_empty_superkey = bool(superkey_matches) and all(s.rstrip("\r") == "" for s in superkey_matches)

        errors = []
        if "patched=true" not in patch_info:
            errors.append("未检测到 patched=true")
        if not observed_version or normalized_version not in expected_versions:
            errors.append(
                f"payload 版本不在允许列表 (observed={observed_version or '<missing>'}, "
                f"expected={','.join(expected_versions)})"
            )
        if not has_empty_superkey:
            observed_sk = superkey_matches[0].rstrip("\r") if superkey_matches else "<missing>"
            errors.append(f"superkey 必须为空 (observed={observed_sk!r})")
        if errors:
            raise RuntimeError(
                f"KPM 镜像校验失败 ({'; '.join(errors)}): observed_version={observed_version or '<missing>'}, "
                f"kpimg_sha256={kpimg_sha256}\n{patch_info}"
            )

        self.kpimg_sha256_actual = kpimg_sha256
        self.kpimg_version_actual = observed_version

        patch_info_inline = " | ".join(line.strip() for line in patch_info.splitlines() if line.strip())
        logger.info(
            "KPM 镜像信息: kpimg_sha256=%s, version=%s, patch_info=%s",
            kpimg_sha256,
            observed_version,
            patch_info_inline,
        )
        self._run_cmd("mv -f oImage Image", cwd=image_dir)
        lz4_out = image_dir / "Image.lz4"
        if lz4_out.is_symlink() or lz4_out.exists():
            lz4_out.unlink()
        self._run_cmd("lz4 -l -9 -f Image Image.lz4", cwd=image_dir)

    def prepare_boot_images(self) -> list:
        logger.info("=== 准备启动镜像 ===")
        bootimgs_dir = self.work_dir / "bootimgs"
        bootimgs_dir.mkdir(exist_ok=True)
        artifacts: list = []

        if self.config.android_version in ("android12", "android13"):
            image_source = self.work_dir / f"out/{self.config.android_version}-{self.config.kernel_version}/dist"
        else:
            image_source = self.work_dir / "bazel-bin/common/kernel_aarch64"

        for image_name in ("Image", "Image.lz4", "Image.gz"):
            src = image_source / image_name
            if src.exists():
                self._run_cmd(
                    f"cp -f {q(src)} {q(bootimgs_dir)}/ && cp -f {q(src)} {q(self.work_dir)}/",
                    cwd=self.work_dir,
                )

        if (self.work_dir / "Image").exists():
            self._run_cmd("gzip -n -k -f -9 Image", cwd=self.work_dir, check=False)

        if self.config.android_version == "android12":
            self._prepare_android12_boot_images(bootimgs_dir, artifacts)
        else:
            self._create_boot_image_variants(bootimgs_dir, artifacts, has_ramdisk=False)
        return artifacts

    def _prepare_android12_boot_images(self, bootimgs_dir: Path, artifacts: list):
        gki_url = (
            "https://dl.google.com/android/gki/gki-certified-boot-android12-5.10-"
            f"{self.config.os_patch_level}_{self.config.revision}.zip"
        )
        fallback_url = "https://dl.google.com/android/gki/gki-certified-boot-android12-5.10-2023-01_r1.zip"
        probe = self._run_cmd(
            f"curl -sL -w '%{{http_code}}' {q(gki_url)} -o /dev/null",
            check=False,
            capture_output=True,
        )
        url = gki_url if "200" in (probe.stdout or "") else fallback_url

        self._run_cmd(f"curl -fLo gki-kernel.zip {q(url)}", cwd=bootimgs_dir)
        self._run_cmd("unzip -o gki-kernel.zip && rm gki-kernel.zip", cwd=bootimgs_dir)

        boot_img_path = bootimgs_dir / "boot-5.10.img"
        if boot_img_path.exists():
            self._run_cmd(f"$UNPACK_BOOTIMG --boot_img={q(boot_img_path)}", cwd=bootimgs_dir)
        self._create_boot_image_variants(bootimgs_dir, artifacts, has_ramdisk=True)

    def _create_boot_image_variants(
        self, bootimgs_dir: Path, artifacts: list, has_ramdisk: bool = False
    ):
        if (bootimgs_dir / "Image").exists():
            self._run_cmd("gzip -n -k -f -9 Image", cwd=bootimgs_dir, check=False)

        for kernel_file, output_file in (
            ("Image", "boot.img"),
            ("Image.gz", "boot-gz.img"),
            ("Image.lz4", "boot-lz4.img"),
        ):
            kernel_path = bootimgs_dir / kernel_file
            if not kernel_path.exists():
                continue
            cmd = f"$MKBOOTIMG --header_version 4 --kernel {kernel_file} --output {output_file}"
            if has_ramdisk:
                cmd += f" --ramdisk out/ramdisk --os_version 12.0.0 --os_patch_level {self.config.os_patch_level}"
            self._run_cmd(cmd, cwd=bootimgs_dir, check=False)
            if self.env.get("BOOT_SIGN_KEY_PATH"):
                self._run_cmd(
                    f"$AVBTOOL add_hash_footer --partition_name boot "
                    f"--partition_size $((64 * 1024 * 1024)) --image {output_file} "
                    f'--algorithm SHA256_RSA2048 --key "$BOOT_SIGN_KEY_PATH"',
                    cwd=bootimgs_dir,
                )
            else:
                logger.warning("未配置 BOOT_SIGN_KEY，生成未签名的通用 boot 镜像")
            dest = self.work_dir / f"{self.config.artifact_prefix}-{output_file}"
            self._run_cmd(f"cp {output_file} {q(dest)}", cwd=bootimgs_dir, check=False)
            if dest.exists():
                artifacts.append(str(dest))

    def create_anykernel_zips(self) -> list:
        logger.info("=== 创建 AnyKernel3 ZIP 文件 ===")
        artifacts = []
        ak3_dir = self.anykernel_dir

        for suffix in ("", "-lz4", "-gz"):
            image_file = f"Image{suffix}"
            image_path = self.work_dir / image_file
            if not image_path.exists():
                continue
            zip_name = f"{self.config.artifact_prefix}-AnyKernel3{suffix}.zip"
            zip_path = self.work_dir / zip_name
            self._run_cmd(f"cp {q(image_path)} {q(ak3_dir)}/", cwd=self.work_dir)
            self._run_cmd(f"zip -r {q(zip_path)} ./*", cwd=ak3_dir)
            self._run_cmd(f"rm -f {q(ak3_dir / image_file)}", cwd=self.work_dir, check=False)
            if zip_path.exists():
                artifacts.append(str(zip_path))
        return artifacts

    def _susfs_version(self) -> str:
        header = self.susfs_dir / "kernel_patches/include/linux/susfs.h"
        if header.exists():
            match = re.search(r'#define\s+SUSFS_VERSION\s+"([^"]+)"', self._read(header))
            if match:
                return match.group(1)
        return "unknown"

    def _write_build_info(self, artifacts: list) -> Path:
        kv = self.config.kernel_version
        if not self.config.use_susfs:
            susfs_source = "disabled"
            susfs_commit = ""
        elif kv == "6.18":
            susfs_source = "bundled-gki-android17-6.18-port"
            susfs_commit = "local-6.12-port"
        elif kv == "6.12":
            susfs_source = SUSFS_REPO_CONFIG["android16_url"]
            susfs_commit = self._git_output(["rev-parse", "--short=12", "HEAD"], self.susfs_dir)
        else:
            susfs_source = SUSFS_REPO_CONFIG["default_url"]
            susfs_commit = self._git_output(["rev-parse", "--short=12", "HEAD"], self.susfs_dir)

        info = {
            "config": self.config.to_dict(),
            "ksu": {
                "requested_ref": self.config.kernelsu_ref,
                "resolved_ref": self.ksu_ref_actual,
                "commit": self.ksu_commit_actual,
                "version_code": self.config.ksu_version_code,
            },
            "susfs": {
                "source": susfs_source,
                "version": self._susfs_version(),
                "requested_ref": self.config.susfs_commit,
                "commit": susfs_commit,
            },
            "kpm": {
                "requested": self.config.use_kpm,
                "effective": self.config.kpm_effective,
                "kpimg_sha256": self.kpimg_sha256_actual,
                "kpimg_version": self.kpimg_version_actual,
            },
            "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "artifacts": [Path(a).name for a in artifacts],
        }
        path = self.work_dir / f"build-info-{self.config.config_name}.json"
        self._write(path, json.dumps(info, indent=2, ensure_ascii=False) + "\n")
        return path

    def build(self) -> BuildResult:
        start_time = time.time()
        logger.info("=" * 50)
        logger.info("开始 GKI Kernel 构建 - %s", self.config.config_name)
        logger.info("=" * 50)

        try:
            self._kill_stale_downloads()
            self._clean_previous_outputs()
            self.clone_repositories()
            self.clone_toolchain()
            self.setup_repo_tool()
            self.init_and_sync_kernel()
            self.apply_toolchain_fixes()
            self.add_kernel_supatch()
            self.add_kernelsu()
            self.enable_avc_log_spoofing()
            self.verify_susfs_integration()
            self.add_bbg()
            self.apply_susfs_patches()
            self.verify_avc_log_spoofing()
            self.apply_sukisu_patches()
            self.apply_zram_patches()
            self.apply_task_mmu_fixes()
            self.configure_kernel()
            self.configure_kernel_name()
            self.show_kernel_config()

            if not self.build_kernel():
                return BuildResult(
                    success=False,
                    config=self.config,
                    message="内核编译失败",
                    build_time=time.time() - start_time,
                )
            self.verify_kernel_config()

            self.patch_kpm_image()
            artifacts = []
            artifacts.extend(self.prepare_boot_images())
            artifacts.extend(self.create_anykernel_zips())
            artifacts.append(str(self._write_build_info(artifacts)))

            build_time = time.time() - start_time
            logger.info("构建成功! 耗时: %.2f 秒, 生成 %d 个产物", build_time, len(artifacts))
            return BuildResult(
                success=True,
                config=self.config,
                message="构建成功",
                artifacts=artifacts,
                build_time=build_time,
            )
        except Exception as e:
            logger.exception("构建过程出错")
            return BuildResult(
                success=False,
                config=self.config,
                message=str(e),
                build_time=time.time() - start_time,
            )
