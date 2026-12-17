"""Command-line interface for apple-feedback."""

from __future__ import annotations

import argparse
import datetime
import json
import os
import sys
from typing import Dict, List, Optional, Tuple

from . import __version__
from .catalog import FeedbackCatalog
from .privatize import capture_and_privatize_sysdiagnose, privatize_sysdiagnose
from .sysinfo import generate_privatized_sysinfo
from .url_builder import (
    FeedbackDraftRequest,
    build_feedback_url,
    build_show_url,
    open_feedback_url,
    stage_attachments,
    validate_url_with_feedbackcore,
)


def _occurred_at_answers(spec: str, now: Optional[datetime.datetime] = None) -> Dict[str, str]:
    """Compute :datetime_req and its nested follow-up answers (:timenew_req/:date_req + ISO-8601 picker)."""
    cur = now or datetime.datetime.now().astimezone()
    if spec.strip().lower() == "now":
        dt = cur
    else:
        dt = datetime.datetime.fromisoformat(spec.strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=cur.tzinfo)
    iso_utc = dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    age_sec = max(0.0, (cur - dt).total_seconds())
    if age_sec < 300:
        return {
            ":datetime_req": "It's happening right now",
            ":time_now_picker_req": iso_utc,
        }
    if age_sec < 3600:
        return {
            ":datetime_req": "Less than 1 hour ago",
            ":timenew_req": "Yes",
            ":time_picker_req": iso_utc,
        }
    if age_sec < 6 * 3600:
        return {
            ":datetime_req": "Between 1-6 hours ago",
            ":timenew_req": "Yes",
            ":time_picker_req": iso_utc,
        }
    if age_sec < 12 * 3600:
        return {
            ":datetime_req": "Between 6-12 hours ago",
            ":timenew_req": "Yes",
            ":time_picker_req": iso_utc,
        }
    if age_sec < 24 * 3600:
        return {
            ":datetime_req": "Between 12-24 hours ago",
            ":timenew_req": "Yes",
            ":time_picker_req": iso_utc,
        }
    return {
        ":datetime_req": "More than 24 hours ago",
        ":date_req": "Yes",
        ":date_picker_req": iso_utc,
    }


def _parse_kv_list(items: Optional[List[str]]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for item in items or []:
        if "=" not in item:
            raise SystemExit(f"Expected KEY=VALUE, got: {item!r}")
        k, v = item.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def _parse_attachments(items: Optional[List[str]]) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    for idx, item in enumerate(items or [], 1):
        if "=" in item and not os.path.exists(item):
            k, p = item.split("=", 1)
            out.append((k.strip(), p.strip()))
        else:
            base = os.path.splitext(os.path.basename(item))[0] or f"file_{idx}"
            out.append((base, item))
    return out


def cmd_forms(args: argparse.Namespace) -> int:
    cat = FeedbackCatalog()
    forms = cat.list_forms()
    if args.json:
        print(
            json.dumps(
                [
                    {
                        "name": f.name,
                        "platform": f.platform,
                        "form_identifier": f.tat,
                        "cached_locally": f.bug_form_pk is not None,
                    }
                    for f in forms
                ],
                indent=2,
            )
        )
        return 0
    for f in forms:
        cached = "cached" if f.bug_form_pk is not None else "remote"
        print(f"{f.tat:22s}  {f.platform:12s}  [{cached:6s}]  {f.name}")
    return 0


def cmd_areas(args: argparse.Namespace) -> int:
    cat = FeedbackCatalog()
    form_id = cat.resolve_form_identifier(args.platform)
    choices = cat.list_choices(":area", form_identifier=form_id)
    if args.filter:
        flt = args.filter.lower()
        choices = [c for c in choices if flt in c.title.lower() or flt in c.value.lower()]
    if args.json:
        print(json.dumps([{"value": c.value, "title": c.title} for c in choices], indent=2))
        return 0
    if not choices and not cat.is_form_cached(form_id):
        print(
            f"Form '{form_id}' is not cached locally in feedback.sqlite yet.\n"
            f"Open a draft once (`open 'applefeedback://new?form_identifier={form_id}'`) so Feedback Assistant "
            f"fetches its questions, or pass an explicit --area value.",
            file=sys.stderr,
        )
        return 1
    for c in choices:
        print(f"{c.value:30s}  {c.title.lstrip('\u200c')}")
    return 0


def cmd_questions(args: argparse.Namespace) -> int:
    cat = FeedbackCatalog()
    form_id = cat.resolve_form_identifier(args.platform)
    if not cat.is_form_cached(form_id):
        print(
            f"Form '{form_id}' is not cached locally in feedback.sqlite yet. "
            f"Open a draft once (`open 'applefeedback://new?form_identifier={form_id}'`) to fetch its schema.",
            file=sys.stderr,
        )
        return 1

    if args.area:
        answers: Dict[str, str] = {}
        resolved_area = cat.resolve_area(area=args.area, form_identifier=form_id)
        if resolved_area:
            answers[":area"] = resolved_area
        if args.type:
            resolved_type = cat.resolve_type(args.type, form_identifier=form_id)
            if resolved_type:
                answers[":type_req"] = resolved_type
        for k, v in _parse_kv_list(args.answer).items():
            norm_k = k if k.startswith(":") else f":{k}"
            answers[norm_k] = cat.resolve_question_choice(norm_k, v, form_identifier=form_id)
        qs = cat.visible_questions(form_identifier=form_id, answers=answers)
        if args.filter:
            flt = args.filter.lower()
            qs = [q for q in qs if flt in q.role.lower() or flt in q.text.lower()]
    else:
        qs = cat.list_questions(form_identifier=form_id, role_filter=args.filter)

    if args.json:
        payload = [
            {
                "role": q.role,
                "text": q.text,
                "answer_type": q.answer_type,
                "required": q.required,
                "conditional": q.conditional,
                "choices": [{"value": c.value, "title": c.title} for c in q.choices],
            }
            for q in qs
        ]
        print(json.dumps(payload, indent=2))
        return 0
    for q in qs:
        if q.answer_type == 5:  # file drop zone
            continue
        flags = []
        if q.required or q.role.endswith("_req"):
            flags.append("required")
        if q.conditional:
            flags.append("conditional")
        if q.answer_type == 6:
            flags.append("info")
        flag_s = f" [{', '.join(flags)}]" if flags else ""
        print(f"{q.role}{flag_s}: {q.text.strip()}")
        if args.area and q.role == ":area":
            print(f"    (selected: {answers.get(':area')})")
            continue
        for c in q.choices:
            print(f"    {c.value:32s} -> {c.title.lstrip('\u200c')}")
    return 0


def cmd_sysinfo(args: argparse.Namespace) -> int:
    out_p, sz, leaks = generate_privatized_sysinfo(args.out)
    print(f"Privatized System Information Report: {out_p} ({sz / 1024:.1f} KB)")
    if leaks:
        print(f"WARNING: Privacy audit found {len(leaks)} potential leaks: {leaks}", file=sys.stderr)
        return 1
    print("Privacy audit: 0 leaks detected.")
    return 0


def cmd_file(args: argparse.Namespace) -> int:
    cat = FeedbackCatalog()

    # Load optional JSON payload (supports both native apple-feedback JSON and xcfb feedback-submission.json)
    payload: Dict[str, object] = {}
    if args.payload:
        with open(os.path.expanduser(args.payload), "r", encoding="utf-8") as f:
            payload = json.load(f)

    category_obj = payload.get("category") if isinstance(payload.get("category"), dict) else {}

    platform = args.platform or str(payload.get("platform") or "macos")
    payload_tat = payload.get("form_identifier") or category_obj.get("tat") or category_obj.get("classification")
    form_id = args.form_identifier or (
        str(payload_tat) if payload_tat else cat.resolve_form_identifier(platform)
    )

    title = args.title or str(payload.get("title") or "")
    description = args.description or str(payload.get("description") or "")
    if args.description_file:
        with open(os.path.expanduser(args.description_file), "r", encoding="utf-8") as f:
            description = f.read().strip()

    if not title:
        raise SystemExit("Error: --title is required (or set 'title' in --payload)")
    if not description:
        raise SystemExit("Error: --description or --description-file is required")

    raw_area = args.area or (
        str(payload["area"]) if payload.get("area") else (str(category_obj["area"]) if category_obj.get("area") else None)
    )
    bundle_id = args.bundle_id or (str(payload["bundle_id"]) if payload.get("bundle_id") else None)
    resolved_area = cat.resolve_area(area=raw_area, bundle_id=bundle_id, form_identifier=form_id)

    raw_type = args.type or (
        str(payload["type"]) if payload.get("type") else (str(payload["kind"]) if payload.get("kind") else None)
    )
    resolved_type = cat.resolve_type(raw_type, form_identifier=form_id)

    extra_answers: Dict[str, str] = {}
    if isinstance(payload.get("answers"), dict):
        for k, v in payload["answers"].items():
            norm_k = k if str(k).startswith(":") else f":{k}"
            extra_answers[norm_k] = cat.resolve_question_choice(norm_k, str(v), form_identifier=form_id)
    for k, v in _parse_kv_list(args.answer).items():
        norm_k = k if k.startswith(":") else f":{k}"
        extra_answers[norm_k] = cat.resolve_question_choice(norm_k, v, form_identifier=form_id)

    # Evaluate ZCONDITIONS for cached forms: auto-fill --occurred-at if :datetime_req is visible,
    # hide :type_req if not applicable to this area, and find unanswered follow-ups
    unanswered_followups = []
    if cat.is_form_cached(form_id) and resolved_area:
        probe_answers = {":area": resolved_area, **extra_answers}
        if resolved_type:
            probe_answers[":type_req"] = resolved_type
        visible = cat.visible_questions(form_identifier=form_id, answers=probe_answers)
        visible_roles = {q.role for q in visible}
        if resolved_type and ":type_req" not in visible_roles:
            resolved_type = None
            probe_answers.pop(":type_req", None)
            visible = cat.visible_questions(form_identifier=form_id, answers=probe_answers)
            visible_roles = {q.role for q in visible}

        if args.occurred_at and ":datetime_req" in visible_roles:
            for k, v in _occurred_at_answers(args.occurred_at).items():
                extra_answers.setdefault(k, v)
            probe_answers = {":area": resolved_area, **extra_answers}
            if resolved_type:
                probe_answers[":type_req"] = resolved_type
            visible = cat.visible_questions(form_identifier=form_id, answers=probe_answers)

        answered_roles = {":title", ":description", ":area", ":required_file_zone", ":new_siri_on"}
        if resolved_type:
            answered_roles.add(":type_req")
        answered_roles.update(extra_answers.keys())
        for q in visible:
            if q.answer_type in (5, 6):  # file zone / info-only banner
                continue
            if q.role not in answered_roles:
                unanswered_followups.append(q)
    elif args.occurred_at:
        for k, v in _occurred_at_answers(args.occurred_at).items():
            extra_answers.setdefault(k, v)

    # Support xcfb's "snapshot" field as sysdiagnose if it looks like a sysdiagnose archive, else regular attachment
    payload_snapshot = str(payload["snapshot"]) if payload.get("snapshot") else None
    sysdiag_path = args.sysdiagnose or (str(payload["sysdiagnose"]) if payload.get("sysdiagnose") else None)
    attach_list = _parse_attachments(args.attach)
    if payload_snapshot and os.path.isfile(os.path.expanduser(payload_snapshot)):
        if not sysdiag_path and "sysdiagnose" in os.path.basename(payload_snapshot).lower():
            sysdiag_path = payload_snapshot
        else:
            base = os.path.splitext(os.path.basename(payload_snapshot))[0] or "snapshot"
            attach_list.append((base, payload_snapshot))
    if isinstance(payload.get("attachments"), list):
        for idx, p in enumerate(payload["attachments"], 1):
            base = os.path.splitext(os.path.basename(str(p)))[0] or f"payload_file_{idx}"
            attach_list.append((base, str(p)))

    sysinfo_path = args.sysinfo or (str(payload["sysinfo"]) if payload.get("sysinfo") else None)
    is_macos_form = "macos" in form_id.lower() or form_id.lower() == "developertools.fba"
    auto_sysinfo = (not args.no_sysinfo) and (sysinfo_path is None) and is_macos_form

    req = FeedbackDraftRequest(
        form_identifier=form_id,
        title=title,
        description=description,
        area=resolved_area,
        issue_type=resolved_type,
        bundle_id=bundle_id,
        extra_answers=extra_answers,
        attachments=attach_list,
        sysdiagnose_path=sysdiag_path,
        sysinfo_path=sysinfo_path,
        team_type=args.team_type,
    )

    if args.dry_run:
        staged = None
        url = build_feedback_url(req, staged_attachments=None)
    else:
        staged = stage_attachments(
            req.attachments,
            sysdiagnose_path=req.sysdiagnose_path,
            sysinfo_path=req.sysinfo_path,
            auto_sysinfo=auto_sysinfo,
        )
        url = build_feedback_url(req, staged_attachments=staged)

    validation = validate_url_with_feedbackcore(url)

    summary = {
        "form_identifier": req.form_identifier,
        "area": req.area,
        "type": req.issue_type,
        "title": req.title,
        "extra_answers": req.extra_answers,
        "auto_sysinfo": auto_sysinfo,
        "unanswered_followups": [
            {"role": q.role, "text": q.text.strip(), "choices": [c.value for c in q.choices]}
            for q in unanswered_followups
        ],
        "staged_attachments": [
            {"key": s.key, "source": s.source_path, "staged": s.staged_path, "bytes": s.size_bytes}
            for s in (staged or [])
        ],
        "url_length": len(url),
        "validation": validation,
        "dry_run": bool(args.dry_run),
    }

    if args.json_out:
        out_p = os.path.expanduser(args.json_out)
        os.makedirs(os.path.dirname(out_p) or ".", exist_ok=True)
        with open(out_p, "w", encoding="utf-8") as f:
            json.dump({**summary, "url": url}, f, indent=2)

    if not validation.get("ok"):
        print(f"ERROR: FeedbackCore rejected URL: {validation.get('error')}", file=sys.stderr)
        return 2

    if args.dry_run:
        if args.json:
            print(json.dumps({**summary, "url": url}, indent=2))
        else:
            print(f"[dry-run] form_identifier : {req.form_identifier}")
            print(f"[dry-run] area            : {req.area}")
            print(f"[dry-run] type (:type_req): {req.issue_type or '(not used by this area)'}")
            print(f"[dry-run] title           : {req.title}")
            if req.extra_answers:
                print(f"[dry-run] extra answers   : {req.extra_answers}")
            print(f"[dry-run] auto_sysinfo    : {auto_sysinfo}")
            print(f"[dry-run] URL length      : {len(url)}")
            print(f"[dry-run] validation      : OK")
            if unanswered_followups:
                print("[dry-run] visible follow-up questions you can also pre-fill with --answer ROLE=VALUE:")
                for q in unanswered_followups:
                    ch = f"  choices={[c.value for c in q.choices]}" if q.choices else ""
                    print(f"    {q.role}: {q.text.strip()}{ch}")
        return 0

    rc = open_feedback_url(url)
    if args.json:
        print(json.dumps({**summary, "open_rc": rc}, indent=2))
        return rc

    print(f"Opened Feedback Assistant draft ({req.form_identifier}):")
    print(f"  Area  : {req.area or '(unset)'}")
    print(f"  Type  : {req.issue_type or '(not used by this area)'}")
    print(f"  Title : {req.title}")
    if req.extra_answers:
        print(f"  Extra : {req.extra_answers}")
    if staged:
        print("  Attachments (staged in /private/var/tmp/ for Feedback Assistant sandbox):")
        for s in staged:
            print(f"    - [{s.key}] {os.path.basename(s.staged_path)} ({s.size_bytes / 1024:.1f} KB)")
    if unanswered_followups:
        print("\n  Additional visible follow-up questions for this category (optional --answer ROLE=VALUE):")
        for q in unanswered_followups:
            ch = f" -> {[c.value for c in q.choices]}" if q.choices else ""
            print(f"    - {q.role}: {q.text.strip()}{ch}")
    if sysdiag_path or auto_sysinfo or sysinfo_path:
        print(
            "\nNote: Feedback Assistant auto-gathers its own unprivatized 'macOS Sysdiagnose' / "
            "'macOS System Information Report' on new drafts — click the trash icon next to those default "
            "rows before clicking Submit so only your privatized files are uploaded."
        )
    return rc


def cmd_privatize(args: argparse.Namespace) -> int:
    res = privatize_sysdiagnose(
        source=args.source,
        out_archive=args.out,
        process_name=args.process,
        pid=args.pid,
        extra_sample_path=args.sample,
        include_windowserver=not args.no_windowserver,
        log_window=args.log_window,
        keep_stage_dir=args.keep_dir,
        privatizer=args.privatizer,
        privatizer_profile=args.privatizer_profile,
    )
    print(f"Privatized sysdiagnose [{res.backend}]: {res.archive_path} ({os.path.getsize(res.archive_path) / 1024:.1f} KB)")
    for fn, sz in res.files_included:
        print(f"  {fn:45s} {sz / 1024:8.1f} KB")
    if res.audit_leaks:
        print(f"WARNING: Privacy audit found {len(res.audit_leaks)} potential leaks: {res.audit_leaks}", file=sys.stderr)
        return 1
    print("Privacy audit: 0 leaks detected.")
    if res.inspector_summary:
        print("\nBackend/auditor summary:")
        print(res.inspector_summary)
    return 0


def cmd_capture(args: argparse.Namespace) -> int:
    res = capture_and_privatize_sysdiagnose(
        out_archive=args.out,
        process_name=args.process,
        pid=args.pid,
        sample_seconds=args.sample_seconds,
        log_window=args.log_window,
        privatizer=args.privatizer,
        privatizer_profile=args.privatizer_profile,
    )
    print(f"Captured & privatized sysdiagnose [{res.backend}]: {res.archive_path} ({os.path.getsize(res.archive_path) / 1024:.1f} KB)")
    for fn, sz in res.files_included:
        print(f"  {fn:45s} {sz / 1024:8.1f} KB")
    if res.audit_leaks:
        print(f"WARNING: Privacy audit found {len(res.audit_leaks)} potential leaks: {res.audit_leaks}", file=sys.stderr)
        return 1
    print("Privacy audit: 0 leaks detected (raw sysdiagnose deleted).")
    if res.inspector_summary:
        print("\nBackend/auditor summary:")
        print(res.inspector_summary)
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    url = build_show_url(args.feedback_id)
    if args.dry_run:
        print(url)
        return 0
    return open_feedback_url(url)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="apple-feedback",
        description="Prepare, privatize diagnostics for, and pre-fill Apple Feedback Assistant drafts via CLI.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    # forms
    pf = sub.add_parser("forms", help="List available Feedback Assistant form identifiers")
    pf.add_argument("--json", action="store_true")
    pf.set_defaults(func=cmd_forms)

    # areas
    pa = sub.add_parser("areas", help="List valid :area choices for a platform")
    pa.add_argument("--platform", default="macos", help="Platform or form_identifier (default: macos)")
    pa.add_argument("--filter", help="Case-insensitive substring filter")
    pa.add_argument("--json", action="store_true")
    pa.set_defaults(func=cmd_areas)

    # questions
    pq = sub.add_parser("questions", help="List form questions & valid choices (evaluates ZCONDITIONS when --area given)")
    pq.add_argument("--platform", default="macos", help="Platform or form_identifier (default: macos)")
    pq.add_argument("--area", help="Evaluate conditional questions visible for this area (e.g. Finder, sysperform, other, wifi)")
    pq.add_argument("--type", help="Issue type for condition evaluation (e.g. bug, perf, crash, suggestion)")
    pq.add_argument("--answer", action="append", help="Extra answers ROLE=VALUE for nested condition evaluation")
    pq.add_argument("--filter", help="Filter question role/text (e.g. finder, displays, wifi)")
    pq.add_argument("--json", action="store_true")
    pq.set_defaults(func=cmd_questions)

    # sysinfo
    psi = sub.add_parser("sysinfo", help="Generate a standalone privatized macOS System Information Report (.spx)")
    psi.add_argument("--out", required=True, help="Output .spx path")
    psi.set_defaults(func=cmd_sysinfo)

    # file
    pl = sub.add_parser("file", help="Stage attachments in /private/var/tmp and open a pre-filled Feedback Assistant draft")
    pl.add_argument("--payload", help="Optional JSON payload file (native or xcfb feedback-submission.json; CLI flags override)")
    pl.add_argument("--platform", default=None, help="Platform alias (macos, ios, devtools, visionos, ...; default: macos)")
    pl.add_argument("--form-identifier", dest="form_identifier", help="Explicit form_identifier (e.g. public.macos)")
    pl.add_argument("--area", help="Area title, alias, or choice value (e.g. Finder, sysperform, other, 'Displays & Graphics')")
    pl.add_argument("--bundle-id", dest="bundle_id", help="App bundle ID (auto-maps to :area if --area omitted)")
    pl.add_argument("--type", help="Issue type (bug, crash, perf, suggestion, or full choice title/value)")
    pl.add_argument("--title", help="Feedback report title")
    pl.add_argument("--description", help="Feedback report description text")
    pl.add_argument("--description-file", dest="description_file", help="Read description from file")
    pl.add_argument("--answer", action="append", help="Extra conditional answer ROLE=VALUE (repeatable)")
    pl.add_argument(
        "--occurred-at",
        dest="occurred_at",
        help="Timestamp when issue occurred ('now' or ISO-8601 like 2026-12-15T15:49:09-08:00); auto-fills :datetime_req & date/time pickers",
    )
    pl.add_argument("--sysdiagnose", help="Privatized sysdiagnose .tar.gz path (auto-named for macOS matcher)")
    pl.add_argument("--sysinfo", help="Custom privatized .spx path (default: auto-generate privatized .spx on macOS forms)")
    pl.add_argument("--no-sysinfo", action="store_true", help="Do not auto-generate/attach a privatized System Information Report")
    pl.add_argument("--attach", action="append", help="Attachment path or KEY=PATH (repeatable)")
    pl.add_argument("--team-type", dest="team_type", help="Optional team_type parameter")
    pl.add_argument("--json-out", dest="json_out", help="Write resolved draft metadata + URL to JSON file")
    pl.add_argument("--dry-run", action="store_true", help="Validate & print summary without staging/opening")
    pl.add_argument("--json", action="store_true")
    pl.set_defaults(func=cmd_file)

    # privatize
    pp = sub.add_parser("privatize", help="Privatize an existing sysdiagnose directory or .tar.gz")
    pp.add_argument("source", help="Path to raw sysdiagnose directory or .tar.gz")
    pp.add_argument("--out", required=True, help="Output privatized .tar.gz path")
    pp.add_argument(
        "--privatizer",
        choices=("auto", "fakemustache", "sysdiagnose-inspector", "builtin"),
        default="auto",
        help="Privatizer backend (default: auto -> fakemustache -> sysdiagnose-inspector -> builtin)",
    )
    pp.add_argument(
        "--privatizer-profile",
        dest="privatizer_profile",
        choices=("balanced", "strict"),
        default="balanced",
        help="Profile passed to fakemustache (default: balanced)",
    )
    pp.add_argument("--process", help="Target process name (builtin allowlist backend)")
    pp.add_argument("--pid", type=int, help="Target process PID (builtin allowlist backend)")
    pp.add_argument("--sample", help="Optional extra symbolicated sample file (builtin backend)")
    pp.add_argument("--log-window", default="10m", help="Unified log window for target process (default: 10m)")
    pp.add_argument("--no-windowserver", action="store_true", help="Exclude WindowServer from spindump/top (builtin backend)")
    pp.add_argument("--keep-dir", action="store_true", help="Keep unpacked privatized directory next to .tar.gz (builtin backend)")
    pp.set_defaults(func=cmd_privatize)

    # capture
    pc = sub.add_parser("capture", help="Capture a live sysdiagnose (+ sample), privatize it, and delete the raw capture")
    pc.add_argument("--out", required=True, help="Output privatized .tar.gz path")
    pc.add_argument(
        "--privatizer",
        choices=("auto", "fakemustache", "sysdiagnose-inspector", "builtin"),
        default="auto",
        help="Privatizer backend (default: auto -> fakemustache -> sysdiagnose-inspector -> builtin)",
    )
    pc.add_argument(
        "--privatizer-profile",
        dest="privatizer_profile",
        choices=("balanced", "strict"),
        default="balanced",
        help="Profile passed to fakemustache (default: balanced)",
    )
    pc.add_argument("--process", help="Target process name (e.g. Finder)")
    pc.add_argument("--pid", type=int, help="Target process PID")
    pc.add_argument("--sample-seconds", type=int, default=5, help="Seconds to sample target PID (default: 5)")
    pc.add_argument("--log-window", default="10m", help="Unified log window for target process (default: 10m)")
    pc.set_defaults(func=cmd_capture)

    # show
    ps = sub.add_parser("show", help="Open an existing feedback report (e.g. FB26004691) in Feedback Assistant")
    ps.add_argument("feedback_id", help="Feedback ID (with or without FB prefix)")
    ps.add_argument("--dry-run", action="store_true")
    ps.set_defaults(func=cmd_show)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
