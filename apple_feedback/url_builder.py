"""Build, validate, and open sandbox-safe applefeedback:// URLs."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# Feedback Assistant's sandbox entitlement explicitly grants read-only access to /private/var/tmp/:
#   com.apple.security.temporary-exception.files.absolute-path.read-only = ["/private/var/tmp/", ...]
SANDBOX_STAGE_ROOT = "/private/var/tmp/apple-feedback-cli"

SYSDIAGNOSE_MAC_RE = re.compile(r"^.*sysdiagnose.*[Mm]ac.*\.tar\.gz$")


@dataclass
class StagedAttachment:
    key: str
    source_path: str
    staged_path: str
    size_bytes: int


@dataclass
class FeedbackDraftRequest:
    form_identifier: str
    title: str
    description: str
    area: Optional[str] = None
    issue_type: Optional[str] = None
    bundle_id: Optional[str] = None
    extra_answers: Dict[str, str] = field(default_factory=dict)
    attachments: List[Tuple[str, str]] = field(default_factory=list)  # (key, path)
    sysdiagnose_path: Optional[str] = None
    sysinfo_path: Optional[str] = None
    team_type: Optional[str] = None


def _sanitize_key(raw: str, index: int) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", raw).strip("_")
    return cleaned or f"attachment_{index}"


def _ensure_mac_sysdiagnose_filename(filename: str) -> str:
    if SYSDIAGNOSE_MAC_RE.match(filename):
        return filename
    stem = filename
    if stem.endswith(".tar.gz"):
        stem = stem[:-7]
    elif stem.endswith(".tgz"):
        stem = stem[:-4]
    if "sysdiagnose" not in stem.lower():
        stem = f"sysdiagnose_{stem}"
    if "mac" not in stem.lower():
        stem = f"{stem}_macOS"
    return f"{stem}.tar.gz"


def stage_attachments(
    attachments: List[Tuple[str, str]],
    sysdiagnose_path: Optional[str] = None,
    sysinfo_path: Optional[str] = None,
    auto_sysinfo: bool = False,
    stage_root: str = SANDBOX_STAGE_ROOT,
) -> List[StagedAttachment]:
    """Copy attachments into /private/var/tmp/apple-feedback-cli/<run_id>/ so Feedback Assistant's sandbox can read them."""
    items: List[Tuple[str, str, bool]] = []
    if sysdiagnose_path:
        items.append(("sysdiagnose", sysdiagnose_path, True))
    if sysinfo_path:
        items.append(("sysinfo", sysinfo_path, False))
    for k, p in attachments:
        items.append((k, p, False))

    if not items and not auto_sysinfo:
        return []

    os.makedirs(stage_root, exist_ok=True)
    os.chmod(stage_root, 0o755)

    run_dir = os.path.join(stage_root, f"{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:8]}")
    os.makedirs(run_dir, exist_ok=True)
    os.chmod(run_dir, 0o755)

    staged: List[StagedAttachment] = []
    used_keys = set()
    used_names = set()

    if auto_sysinfo and not sysinfo_path:
        from .sysinfo import generate_privatized_sysinfo

        spx_name = "SystemInformation_macOS_PRIVATIZED.spx"
        spx_dst = os.path.join(run_dir, spx_name)
        _, sz, leaks = generate_privatized_sysinfo(spx_dst)
        if leaks:
            raise RuntimeError(f"Auto-generated sysinfo failed privacy audit: {leaks}")
        used_keys.add("sysinfo")
        used_names.add(spx_name)
        staged.append(
            StagedAttachment(
                key="sysinfo",
                source_path="(auto-generated privatized system_profiler .spx)",
                staged_path=spx_dst,
                size_bytes=sz,
            )
        )

    for idx, (raw_key, src, is_sysdiag) in enumerate(items, 1):
        abs_src = os.path.abspath(os.path.expanduser(src))
        if not os.path.isfile(abs_src):
            raise FileNotFoundError(f"Attachment file not found: {abs_src}")

        key = _sanitize_key(raw_key, idx)
        while key in used_keys:
            key = f"{key}_{idx}"
        used_keys.add(key)

        base_name = os.path.basename(abs_src)
        if is_sysdiag:
            base_name = _ensure_mac_sysdiagnose_filename(base_name)
        while base_name in used_names:
            base_name = f"{idx}_{base_name}"
        used_names.add(base_name)

        dst = os.path.join(run_dir, base_name)
        shutil.copy2(abs_src, dst)
        os.chmod(dst, 0o644)

        staged.append(
            StagedAttachment(
                key=key,
                source_path=abs_src,
                staged_path=dst,
                size_bytes=os.path.getsize(dst),
            )
        )

    return staged


def build_feedback_url(
    req: FeedbackDraftRequest,
    staged_attachments: Optional[List[StagedAttachment]] = None,
) -> str:
    params: List[Tuple[str, str]] = []

    if req.form_identifier:
        params.append(("form_identifier", req.form_identifier))
    if req.bundle_id and not req.area:
        params.append(("bundleID", req.bundle_id))
    if req.team_type:
        params.append(("team_type", req.team_type))

    if req.area:
        params.append(("answers[:area]", req.area))
    if req.issue_type:
        params.append(("answers[:type_req]", req.issue_type))
    if req.title:
        params.append(("answers[:title]", req.title))
    if req.description:
        params.append(("answers[:description]", req.description))

    for role, value in req.extra_answers.items():
        norm_role = role if role.startswith(":") else f":{role}"
        params.append((f"answers[{norm_role}]", value))

    if staged_attachments is not None:
        for att in staged_attachments:
            params.append((f"attach[{att.key}]", att.staged_path))
    else:
        if req.sysdiagnose_path:
            params.append(("attach[sysdiagnose]", os.path.abspath(os.path.expanduser(req.sysdiagnose_path))))
        if req.sysinfo_path:
            params.append(("attach[sysinfo]", os.path.abspath(os.path.expanduser(req.sysinfo_path))))
        for idx, (k, p) in enumerate(req.attachments, 1):
            params.append((f"attach[{_sanitize_key(k, idx)}]", os.path.abspath(os.path.expanduser(p))))

    query = urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
    return f"applefeedback://new?{query}"


def validate_url_with_feedbackcore(url: str) -> Dict[str, object]:
    """Validate URL against macOS FeedbackCore.FBKLaunchAction if PyObjC is available."""
    try:
        import objc
        from Foundation import NSURL

        objc.loadBundle(
            "FeedbackCore",
            globals(),
            bundle_path="/System/Library/PrivateFrameworks/FeedbackCore.framework",
        )
        FBKLaunchAction = objc.lookUpClass("FBKLaunchAction")
        nsurl = NSURL.URLWithString_(url)
        if nsurl is None:
            return {"ok": False, "error": "NSURL.URLWithString_ returned None"}
        action = FBKLaunchAction.actionWithURL_(nsurl)
        if action is None:
            return {"ok": False, "error": "FBKLaunchAction.actionWithURL_ returned None"}

        raw_attachments = dict(action.attachments() or {})
        validated_attachments = {}
        if raw_attachments:
            val_res = FBKLaunchAction.validateURLSchemeFilePathsDictionary_(raw_attachments)
            if val_res:
                validated_attachments = {str(k): str(v) for k, v in val_res.items()}

        qa = {}
        if action.questionAnswerPairs():
            qa = {str(k): [str(x) for x in v] for k, v in action.questionAnswerPairs().items()}

        return {
            "ok": True,
            "action": str(action.action()),
            "form_identifier": str(action.formIdentifier()) if action.formIdentifier() else None,
            "bundle_id": str(action.bundleID()) if action.bundleID() else None,
            "answers": qa,
            "attachments": raw_attachments,
            "validated_attachments": validated_attachments,
        }
    except ImportError:
        return {"ok": True, "skipped": True, "reason": "PyObjC not installed"}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def open_feedback_url(url: str) -> int:
    return subprocess.run(["open", url], check=False).returncode


def build_show_url(feedback_id: str) -> str:
    clean = feedback_id.strip().upper()
    if not clean.startswith("FB"):
        clean = f"FB{clean}"
    return f"applefeedback://show?item={urllib.parse.quote(clean)}"
