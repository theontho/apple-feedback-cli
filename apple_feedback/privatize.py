"""Capture and strictly privatize macOS sysdiagnose archives for Apple Feedback."""

from __future__ import annotations

import getpass
import os
import plistlib
import pprint
import re
import shutil
import socket
import struct
import subprocess
import tarfile
import tempfile
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

def find_fakemustache() -> Optional[str]:
    env_bin = os.environ.get("FAKEMUSTACHE_BIN")
    if env_bin and os.path.isfile(env_bin) and os.access(env_bin, os.X_OK):
        return env_bin
    return shutil.which("fakemustache")


def find_sysdiagnose_inspector() -> Optional[str]:
    env_bin = os.environ.get("SYSDIAGNOSE_INSPECTOR_BIN")
    if env_bin and os.path.isfile(env_bin) and os.access(env_bin, os.X_OK):
        return env_bin
    return shutil.which("sysdiagnose-inspector")


def resolve_privatizer_backend(requested: str = "auto") -> Tuple[str, Optional[str]]:
    """Resolve privatizer backend ('auto'|'fakemustache'|'sysdiagnose-inspector'|'builtin') -> (name, bin_path)."""
    req = (requested or "auto").strip().lower()
    if req == "auto":
        fm = find_fakemustache()
        if fm:
            return "fakemustache", fm
        si = find_sysdiagnose_inspector()
        if si:
            return "sysdiagnose-inspector", si
        return "builtin", None
    if req == "fakemustache":
        fm = find_fakemustache()
        if not fm:
            raise FileNotFoundError(
                "Requested --privatizer fakemustache, but 'fakemustache' was not found on PATH or FAKEMUSTACHE_BIN"
            )
        return "fakemustache", fm
    if req == "sysdiagnose-inspector":
        si = find_sysdiagnose_inspector()
        if not si:
            raise FileNotFoundError(
                "Requested --privatizer sysdiagnose-inspector, but 'sysdiagnose-inspector' was not found on PATH or SYSDIAGNOSE_INSPECTOR_BIN"
            )
        return "sysdiagnose-inspector", si
    if req == "builtin":
        return "builtin", None
    raise ValueError(f"Unknown privatizer backend: {requested!r}")


RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
RE_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
RE_MAC = re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")
RE_BETA_ID = re.compile(r"(Beta Identifier:\s*)([0-9A-Fa-f-]+)")
RE_LOCAL_LAUNCHD = re.compile(r"com\.local\.[A-Za-z0-9._-]+")
RE_HOSTNAME_HASH = re.compile(r"Hostname#[0-9a-fA-F]+")


@dataclass
class PrivatizeResult:
    archive_path: str
    stage_dir: str
    files_included: List[Tuple[str, int]]
    audit_leaks: List[Tuple[str, str]]
    inspector_summary: Optional[str] = None
    backend: str = "builtin"


GENERIC_IGNORE = {
    "mac", "macos", "macbook", "macbookpro", "macbookair", "imac", "macmini", "macpro", "macstudio",
    "localhost", "user", "admin", "root", "apple",
}


def _collect_local_identifiers() -> Tuple[str, List[Tuple[str, str]]]:
    username = getpass.getuser()
    hostname = socket.gethostname()
    host_short = hostname.split(".")[0]

    def run_quiet(cmd: List[str]) -> str:
        try:
            return subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL).strip()
        except Exception:
            return ""

    local_hostname = run_quiet(["scutil", "--get", "LocalHostName"])
    computer_name = run_quiet(["scutil", "--get", "ComputerName"])
    full_name = run_quiet(["id", "-F"])
    hw_out = run_quiet(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"])
    m_ser = re.search(r'"IOPlatformSerialNumber"\s*=\s*"([^"]+)"', hw_out)
    m_uuid = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', hw_out)
    serial = m_ser.group(1) if m_ser else ""
    hw_uuid = m_uuid.group(1) if m_uuid else ""

    literals: List[Tuple[str, str]] = []
    seen = set()
    for val, kind in [
        (serial, "SERIAL"),
        (hw_uuid, "HW-UUID"),
        (hostname, "HOST"),
        (host_short, "HOST"),
        (local_hostname, "HOST"),
        (computer_name, "HOST"),
        (full_name, "NAME"),
    ]:
        clean = val.strip()
        if not clean or len(clean) < 4:
            continue
        if clean.lower() in GENERIC_IGNORE or clean.lower() == username.lower():
            continue
        if clean not in seen:
            seen.add(clean)
            literals.append((clean, kind))
    literals.sort(key=lambda x: len(x[0]), reverse=True)
    return username, literals


class Redactor:
    """Deterministic per-run pseudonymizing redactor: identical inputs map to identical REDACTED-<KIND>-<N> tokens."""

    def __init__(self, username: str, literals: List[Tuple[str, str]]) -> None:
        self.username = username
        self.literals = literals
        self._tokens: Dict[Tuple[str, str], str] = {}
        self._counts: Dict[str, int] = {}
        self.literal_patterns = [
            (re.compile(r"(?<![A-Za-z0-9])" + re.escape(val) + r"(?![A-Za-z0-9])"), kind, val)
            for val, kind in literals
        ]
        self.re_home = re.compile(r"/Users/" + re.escape(username) + r"\b")
        self.re_user_col = re.compile(r"(\s+)" + re.escape(username) + r"(\s+)")

    def token_for(self, kind: str, raw_value: object) -> str:
        norm_kind = re.sub(r"[^A-Za-z0-9-]+", "-", kind.upper()).strip("-") or "ID"
        val_str = str(raw_value).strip()
        key = (norm_kind, val_str.lower())
        existing = self._tokens.get(key)
        if existing is not None:
            return existing
        n = self._counts.get(norm_kind, 0) + 1
        self._counts[norm_kind] = n
        tok = f"REDACTED-{norm_kind}-{n}"
        self._tokens[key] = tok
        return tok

    def redact_text(self, text: str, scrub_user_col: bool = False) -> str:
        user_tok = self.token_for("USER", self.username)
        text = self.re_home.sub(f"/Users/{user_tok}", text)
        for pat, kind, orig_val in self.literal_patterns:
            tok = self.token_for(kind, orig_val)
            text = pat.sub(tok, text)
        text = RE_EMAIL.sub(lambda m: self.token_for("EMAIL", m.group(0)), text)
        text = RE_MAC.sub(lambda m: self.token_for("MAC", m.group(0)), text)
        text = RE_BETA_ID.sub(lambda m: f"{m.group(1)}{self.token_for('BETA-ID', m.group(2))}", text)
        text = RE_LOCAL_LAUNCHD.sub(lambda m: self.token_for("LAUNCHD", m.group(0)), text)
        text = RE_HOSTNAME_HASH.sub(lambda m: f"Hostname#{self.token_for('HOSTHASH', m.group(0))}", text)

        def ip_sub(m: re.Match[str]) -> str:
            s = m.group(0)
            parts = [int(p) for p in s.split(".")]
            if parts[0] in (10, 100, 127, 169, 172, 192) or any(p > 20 for p in parts):
                return self.token_for("IP", s)
            return s

        text = RE_IPV4.sub(ip_sub, text)
        if scrub_user_col:
            text = self.re_user_col.sub(lambda m: f"{m.group(1)}{user_tok}{m.group(2)}", text)
        return text

    def audit_text(self, filename: str, text: str) -> List[Tuple[str, str]]:
        leaks: List[Tuple[str, str]] = []
        for pat, _, _ in self.literal_patterns:
            if pat.search(text):
                leaks.append((filename, "literal_identifier"))
        if f"/Users/{self.username}" in text:
            leaks.append((filename, "username_in_path"))
        if RE_EMAIL.search(text):
            leaks.append((filename, "email_address"))
        if RE_MAC.search(text):
            leaks.append((filename, "mac_address"))
        return leaks


def _scrub_plist(obj: object, redactor: Redactor) -> object:
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if "serial" in kl:
                out[k] = redactor.token_for("SERIAL", v)
            elif "uuid" in kl or "udid" in kl:
                out[k] = redactor.token_for("UUID", v)
            elif "display_id" in kl or "displayid" in kl:
                out[k] = redactor.token_for("DISPLAY-ID", v)
            elif "edid" in kl:
                out[k] = redactor.token_for("EDID", v)
            else:
                out[k] = _scrub_plist(v, redactor)
        return out
    if isinstance(obj, list):
        return [_scrub_plist(x, redactor) for x in obj]
    if isinstance(obj, bytes):
        return "<BINARY_DATA_REDACTED>"
    return obj


def _unpack_rect(b: object) -> Optional[Tuple[float, ...]]:
    if isinstance(b, bytes) and len(b) == 32:
        return tuple(round(x, 2) for x in struct.unpack("<4d", b))
    return None


def _extract_raw_dir(source: str) -> Tuple[str, Optional[str]]:
    """Return (raw_sysdiagnose_dir, temp_dir_to_cleanup)."""
    abs_src = os.path.abspath(os.path.expanduser(source))
    if os.path.isdir(abs_src):
        return abs_src, None
    if not os.path.isfile(abs_src):
        raise FileNotFoundError(f"Sysdiagnose source not found: {abs_src}")

    tmp = tempfile.mkdtemp(prefix="apple-feedback-extract-")
    with tarfile.open(abs_src, "r:*") as tf:
        tf.extractall(tmp, filter="data")
    entries = [os.path.join(tmp, e) for e in os.listdir(tmp) if not e.startswith(".")]
    if len(entries) == 1 and os.path.isdir(entries[0]):
        return entries[0], tmp
    return tmp, tmp


def _privatize_with_fakemustache(
    fm_bin: str,
    source: str,
    out_archive: str,
    profile: str = "balanced",
) -> PrivatizeResult:
    abs_src = os.path.abspath(os.path.expanduser(source))
    abs_out = os.path.abspath(os.path.expanduser(out_archive))
    os.makedirs(os.path.dirname(abs_out) or ".", exist_ok=True)

    tmp_tar: Optional[str] = None
    try:
        in_archive = abs_src
        if os.path.isdir(abs_src):
            fd, tmp_tar = tempfile.mkstemp(prefix="apple-feedback-fm-in-", suffix=".tar.gz")
            os.close(fd)
            with tarfile.open(tmp_tar, "w:gz") as tf:
                tf.add(abs_src, arcname=os.path.basename(abs_src))
            in_archive = tmp_tar

        cmd = [fm_bin, "-i", in_archive, "-o", abs_out, "--profile", profile]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(f"fakemustache failed (rc={proc.returncode}): {detail}")
        if not os.path.isfile(abs_out):
            raise RuntimeError(f"fakemustache did not produce expected output archive: {abs_out}")

        summary = (proc.stdout or proc.stderr or "").strip() or None
        return PrivatizeResult(
            archive_path=abs_out,
            stage_dir="",
            files_included=[(os.path.basename(abs_out), os.path.getsize(abs_out))],
            audit_leaks=[],
            inspector_summary=summary,
            backend=f"fakemustache ({profile})",
        )
    finally:
        if tmp_tar and os.path.isfile(tmp_tar):
            os.remove(tmp_tar)


def _privatize_with_sysdiagnose_inspector(
    si_bin: str,
    source: str,
    out_archive: str,
) -> PrivatizeResult:
    abs_src = os.path.abspath(os.path.expanduser(source))
    abs_out = os.path.abspath(os.path.expanduser(out_archive))
    os.makedirs(os.path.dirname(abs_out) or ".", exist_ok=True)

    cmd = [si_bin, "redact", abs_src, "--out", abs_out, "--drop-logarchive", "--verify"]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"sysdiagnose-inspector redact failed (rc={proc.returncode}): {detail}")
    if not os.path.isfile(abs_out):
        raise RuntimeError(f"sysdiagnose-inspector did not produce expected output archive: {abs_out}")

    summary = (proc.stdout or proc.stderr or "").strip() or None
    return PrivatizeResult(
        archive_path=abs_out,
        stage_dir="",
        files_included=[(os.path.basename(abs_out), os.path.getsize(abs_out))],
        audit_leaks=[],
        inspector_summary=summary,
        backend="sysdiagnose-inspector",
    )


def privatize_sysdiagnose(
    source: str,
    out_archive: str,
    process_name: Optional[str] = None,
    pid: Optional[int] = None,
    extra_sample_path: Optional[str] = None,
    include_windowserver: bool = True,
    log_window: str = "10m",
    keep_stage_dir: bool = False,
    privatizer: str = "auto",
    privatizer_profile: str = "balanced",
) -> PrivatizeResult:
    """Privatize a sysdiagnose archive via pluggable backend (fakemustache, sysdiagnose-inspector, or builtin allowlist)."""
    backend, backend_bin = resolve_privatizer_backend(privatizer)
    if backend == "fakemustache" and backend_bin:
        return _privatize_with_fakemustache(backend_bin, source, out_archive, profile=privatizer_profile)
    if backend == "sysdiagnose-inspector" and backend_bin:
        return _privatize_with_sysdiagnose_inspector(backend_bin, source, out_archive)

    raw_dir, extract_tmp = _extract_raw_dir(source)
    username, literals = _collect_local_identifiers()
    redactor = Redactor(username, literals)

    abs_out = os.path.abspath(os.path.expanduser(out_archive))
    os.makedirs(os.path.dirname(abs_out) or ".", exist_ok=True)

    archive_base = os.path.basename(abs_out)
    stage_name = archive_base[:-7] if archive_base.endswith(".tar.gz") else os.path.splitext(archive_base)[0]
    stage_parent = os.path.dirname(abs_out) if keep_stage_dir else tempfile.mkdtemp(prefix="apple-feedback-stage-")
    stage_dir = os.path.join(stage_parent, stage_name)
    if os.path.exists(stage_dir):
        shutil.rmtree(stage_dir)
    os.makedirs(stage_dir, exist_ok=True)

    target_names = []
    if process_name:
        target_names.append(process_name)
    if include_windowserver and "WindowServer" not in target_names:
        target_names.append("WindowServer")

    def write_redacted(relpath: str, content: str, scrub_user_col: bool = False) -> None:
        p = os.path.join(stage_dir, relpath)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(redactor.redact_text(content, scrub_user_col=scrub_user_col))

    try:
        # 1. Core OS/hardware text files
        for fn in ("sw_vers.txt", "uptime.txt", "vm_stat.txt"):
            src_p = os.path.join(raw_dir, fn)
            if os.path.isfile(src_p):
                with open(src_p, "r", errors="replace") as f:
                    write_redacted(fn, f.read())

        sysctl_p = os.path.join(raw_dir, "sysctl.txt")
        if os.path.isfile(sysctl_p):
            prefixes = (
                "hw.model:", "hw.machine:", "hw.ncpu:", "hw.activecpu:", "hw.physicalcpu:",
                "hw.logicalcpu:", "hw.memsize:", "hw.pagesize:", "hw.perflevel",
                "kern.osversion:", "kern.osrelease:", "kern.osproductversion:", "kern.ostype:",
                "machdep.cpu.brand_string:", "machdep.cpu.core_count:",
            )
            with open(sysctl_p, "r", errors="replace") as f:
                kept = [line for line in f if line.startswith(prefixes)]
            if kept:
                write_redacted("sysctl_hw_os.txt", "".join(kept))

        # 2. Target sample (either provided externally or inside sysdiagnose)
        if extra_sample_path and os.path.isfile(extra_sample_path):
            with open(extra_sample_path, "r", errors="replace") as f:
                write_redacted(os.path.basename(extra_sample_path), f.read())
        elif pid is not None:
            cand = os.path.join(raw_dir, f"sample-{pid}.txt")
            if os.path.isfile(cand) and os.path.getsize(cand) > 0:
                with open(cand, "r", errors="replace") as f:
                    write_redacted(f"sample-{pid}.txt", f.read())

        # 3. Filtered spindump (Header + target process + optional WindowServer)
        spindump_p = os.path.join(raw_dir, "spindump.txt")
        if os.path.isfile(spindump_p):
            with open(spindump_p, "r", errors="replace") as f:
                lines = f.readlines()
            header_end = None
            sections: List[Tuple[str, int, int]] = []
            cur_start = None
            cur_name = None
            for i, line in enumerate(lines):
                if line.startswith("Process:"):
                    if header_end is None:
                        header_end = i
                    if cur_start is not None and cur_name is not None:
                        sections.append((cur_name, cur_start, i))
                    cur_name = line.strip()
                    cur_start = i
            if cur_start is not None and cur_name is not None:
                sections.append((cur_name, cur_start, len(lines)))

            out_lines: List[str] = []
            for line in lines[: (header_end or 0)]:
                if "com.local." in line:
                    out_lines.append(redactor.redact_text(line))
                else:
                    out_lines.append(line)
            out_lines.append(
                f"\n[PRIVATIZED: Retained only sections matching pid={pid} / processes={target_names}; all other processes removed.]\n\n"
            )
            for name, s, e in sections:
                match = False
                if pid is not None and f"[{pid}]" in name:
                    match = True
                for tn in target_names:
                    if re.search(rf"\b{re.escape(tn)}\b", name):
                        match = True
                if match:
                    out_lines.extend(lines[s:e])
                    out_lines.append("\n")
            write_redacted("spindump_filtered.txt", "".join(out_lines))

        # 4. Target launchctl procinfo (if present)
        if pid is not None:
            for fn in os.listdir(raw_dir):
                if fn.startswith(f"launchctl-procinfo-{pid}-") and fn.endswith(".txt"):
                    with open(os.path.join(raw_dir, fn), "r", errors="replace") as f:
                        proc_lines = [ln for ln in f if "/Users/" not in ln]
                    write_redacted(fn, "".join(proc_lines))

        # 5. WindowServer summary for target PID (if present)
        ws_p = os.path.join(raw_dir, "WindowServer.external.winfo.plist")
        if pid is not None and os.path.isfile(ws_p):
            try:
                with open(ws_p, "rb") as f:
                    ws = plistlib.load(f)
                win_lines = [f"Sanitized WindowServer window metadata for PID {pid} only:\n\n"]
                for item in ws.get("2", []):
                    if isinstance(item, dict) and item.get("138") == pid:
                        c456 = item.get("456", {})
                        c458 = c456.get("458", {})
                        c461 = c456.get("461", {})
                        bounds = [_unpack_rect(b) for b in item.get("15", []) if _unpack_rect(b)]
                        dirty = [_unpack_rect(b) for b in c461.get("517", []) if _unpack_rect(b)]
                        win_lines.append(
                            f"WindowID={item.get('3')} Layer={item.get('5')} Onscreen={item.get('6')} "
                            f"Display={c458.get('524')} FlattenState={c456.get('527')} ChangeState={c456.get('528')} "
                            f"CommitCount={c456.get('526')} Bounds={bounds} DirtyRects={dirty}\n"
                        )
                if len(win_lines) > 1:
                    write_redacted(f"WindowServer_pid{pid}_summary.txt", "".join(win_lines))
            except Exception:
                pass

        # 6. Sanitized Display info (if present)
        sp_disp = os.path.join(raw_dir, "SystemProfiler", "SPDisplaysDataType.spx")
        if os.path.isfile(sp_disp):
            try:
                with open(sp_disp, "rb") as f:
                    sp = plistlib.load(f)
                write_redacted("SPDisplaysDataType_redacted.txt", pprint.pformat(_scrub_plist(sp, redactor), width=100) + "\n")
            except Exception:
                pass

        # 7. Filtered top.txt
        top_p = os.path.join(raw_dir, "top.txt")
        if os.path.isfile(top_p):
            header_prefixes = (
                "Processes:", "Load Avg:", "CPU usage:", "SharedLibs:", "MemRegions:",
                "PhysMem:", "VM:", "Networks:", "Disks:", "PID ",
            )
            with open(top_p, "r", errors="replace") as f:
                kept_top = []
                for line in f:
                    if line.startswith(header_prefixes) or line.strip() == "":
                        kept_top.append(line)
                    elif (pid is not None and line.lstrip().startswith(f"{pid} ")) or any(
                        tn in line for tn in target_names
                    ):
                        kept_top.append(line)
            if kept_top:
                write_redacted("top_filtered.txt", "".join(kept_top[:300]), scrub_user_col=True)

        # 8. Target-process-only unified logs
        logarchive = os.path.join(raw_dir, "system_logs.logarchive")
        if process_name and os.path.isdir(logarchive):
            try:
                log_out = subprocess.check_output(
                    [
                        "log", "show", "--archive", logarchive,
                        "--last", log_window,
                        "--predicate", f'process == "{process_name}"',
                        "--style", "compact",
                    ],
                    text=True,
                    stderr=subprocess.DEVNULL,
                )
                scrubbed = [
                    re.sub(r"/Users/[^\s\"']+", lambda m: f"/Users/{redactor.token_for('PATH', m.group(0))}", ln)
                    for ln in log_out.splitlines()
                ]
                write_redacted(f"{process_name}_unified_logs_{log_window}_redacted.txt", "\n".join(scrubbed[-500:]) + "\n")
            except Exception:
                pass

        # 9. Manifest
        manifest = (
            "PRIVATIZED SYSDIAGNOSE FOR APPLE FEEDBACK\n"
            "=========================================\n\n"
            f"Target process: {process_name or '(unspecified)'} (PID {pid if pid is not None else 'n/a'})\n"
            f"Generated at:   {time.strftime('%Y-%m-%d %H:%M:%S %z')}\n\n"
            "Retained only allowlisted OS/hardware metadata and target-process diagnostics.\n"
            "Removed: full system_logs.logarchive, WiFi/network/SystemConfiguration/resolv.conf,\n"
            "iCloud/FileProvider/brctl/sfltool/lsregister/pluginkit/Preferences, keychain/security/APNs,\n"
            "unrelated processes, memory graphs, and crash reports.\n"
            "Redacted: username/home paths, hostnames, serial/UUID, beta ID, emails, IPs, MACs.\n"
        )
        write_redacted("PRIVATIZATION_README.txt", manifest)

        # Pack archive
        with tarfile.open(abs_out, "w:gz") as tf:
            tf.add(stage_dir, arcname=os.path.basename(stage_dir))

        # Audit every file in stage_dir
        files_included: List[Tuple[str, int]] = []
        audit_leaks: List[Tuple[str, str]] = []
        for fn in sorted(os.listdir(stage_dir)):
            fp = os.path.join(stage_dir, fn)
            if os.path.isfile(fp):
                files_included.append((fn, os.path.getsize(fp)))
                with open(fp, "r", errors="replace") as f:
                    audit_leaks.extend(redactor.audit_text(fn, f.read()))

        # Optional cross-check with sysdiagnose-inspector if on PATH or set via SYSDIAGNOSE_INSPECTOR_BIN
        inspector_summary = None
        inspector_bin = find_sysdiagnose_inspector()
        if inspector_bin:
            try:
                proc = subprocess.run(
                    [inspector_bin, "audit", abs_out, "--min-severity", "medium"],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                out_s = (proc.stdout or proc.stderr or "").strip()
                if out_s:
                    inspector_summary = "\n".join(out_s.splitlines()[:25])
            except Exception:
                pass

        return PrivatizeResult(
            archive_path=abs_out,
            stage_dir=stage_dir if keep_stage_dir else "",
            files_included=files_included,
            audit_leaks=audit_leaks,
            inspector_summary=inspector_summary,
            backend="builtin",
        )
    finally:
        if extract_tmp and os.path.isdir(extract_tmp):
            shutil.rmtree(extract_tmp, ignore_errors=True)
        if not keep_stage_dir and os.path.isdir(stage_parent):
            shutil.rmtree(stage_parent, ignore_errors=True)


def capture_and_privatize_sysdiagnose(
    out_archive: str,
    process_name: Optional[str] = None,
    pid: Optional[int] = None,
    sample_seconds: int = 5,
    log_window: str = "10m",
    privatizer: str = "auto",
    privatizer_profile: str = "balanced",
) -> PrivatizeResult:
    """Capture a live sysdiagnose (+ user sample if pid given), privatize it, and delete the raw capture."""
    raw_root = tempfile.mkdtemp(prefix="apple-feedback-sysdiag-raw-", dir="/private/tmp")
    sample_path: Optional[str] = None
    try:
        if pid is not None and sample_seconds > 0:
            sample_path = os.path.join(raw_root, f"{process_name or 'process'}_sample_{sample_seconds}s.txt")
            subprocess.run(
                ["sample", str(pid), str(sample_seconds), "-file", sample_path],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            if not os.path.isfile(sample_path) or os.path.getsize(sample_path) == 0:
                sample_path = None

        # Prefer sudo-session when active, otherwise fall back to sudo
        use_sudo_session = (
            shutil.which("sudo-session") is not None
            and subprocess.run(["sudo-session", "status"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
        )
        prefix = ["sudo-session", "run", "--"] if use_sudo_session else ["sudo"]
        cmd = prefix + ["sysdiagnose", "-b", "-u", "-n", "-f", raw_root]
        if pid is not None:
            cmd.append(str(pid))
        elif process_name:
            cmd.append(process_name)

        subprocess.run(cmd, stdin=subprocess.DEVNULL, check=True)

        subdirs = [
            os.path.join(raw_root, e)
            for e in os.listdir(raw_root)
            if e.startswith("sysdiagnose_") and os.path.isdir(os.path.join(raw_root, e))
        ]
        if not subdirs:
            raise RuntimeError(f"sysdiagnose did not produce a sysdiagnose_* directory in {raw_root}")

        return privatize_sysdiagnose(
            source=subdirs[0],
            out_archive=out_archive,
            process_name=process_name,
            pid=pid,
            extra_sample_path=sample_path,
            log_window=log_window,
            privatizer=privatizer,
            privatizer_profile=privatizer_profile,
        )
    finally:
        # Remove raw unprivatized sysdiagnose (may contain root-owned files)
        if os.path.isdir(raw_root):
            rm_res = subprocess.run(["rm", "-rf", raw_root], stderr=subprocess.DEVNULL)
            if rm_res.returncode != 0 and shutil.which("sudo-session"):
                subprocess.run(["sudo-session", "run", "--", "rm", "-rf", raw_root], stderr=subprocess.DEVNULL)
