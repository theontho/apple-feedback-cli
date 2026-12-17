"""Read-only catalog of Feedback Assistant forms, areas, types, and conditional questions."""

from __future__ import annotations

import json
import os
import sqlite3
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

FEEDBACK_DB_PATH = os.path.expanduser(
    "~/Library/Group Containers/group.com.apple.feedback/Library/Application Support/feedback.sqlite"
)
BUNDLE_MAPPING_PATH = (
    "/System/Library/CoreServices/Applications/Feedback Assistant.app/Contents/Resources/bundle-mapping.json"
)

# Built-in fallback mappings when feedback.sqlite is unavailable
BUILTIN_FORMS: Dict[str, Tuple[str, str]] = {
    "macos": ("public.macos", "macOS"),
    "ios": ("public.ios", "iOS & iPadOS"),
    "ipados": ("public.ios", "iOS & iPadOS"),
    "devtools": ("developertools.fba", "Developer Tools & Resources"),
    "xcode": ("developertools.fba", "Developer Tools & Resources"),
    "sdk": ("dev.tech", "Developer Technologies & SDKs"),
    "visionos": ("public.visionOS", "visionOS"),
    "watchos": ("watchos.public", "watchOS"),
    "tvos": ("tvos.public", "tvOS"),
    "homepod": (":B238", "HomePod"),
    "airpods": ("airpods", "AirPods Beta Firmware"),
    "enterprise": ("ent.edu", "Enterprise & Education"),
    "mfi": ("mfi", "MFi Technologies"),
    "interop": ("interop", "DMA Interoperability"),
}

AREA_ALIASES: Dict[str, str] = {
    "other": "seedx:other",
    "something else": "seedx:other",
    "something else not on this list": "seedx:other",
    "sysperform": "seedx:sysperform",
    "system slow": "seedx:sysperform",
    "system slow / unresponsive": "seedx:sysperform",
    "performance": "seedx:sysperform",
    "syscrashes": "seedx:syscrashes",
    "kernel panic": "seedx:syscrashes",
    "crash": "seedx:syscrashes",
    "displays": "seedx:displaysgraphics",
    "graphics": "seedx:displaysgraphics",
    "settings": "seedx:systempreferences",
    "system settings": "seedx:systempreferences",
    "sleep": "seedx:powermanagement",
    "wake": "seedx:powermanagement",
    "wifi": "seedx:wifi",
    "wi-fi": "seedx:wifi",
    "bluetooth": "seedx:bluetooth",
    "storage": "seedmacos:storage",
    "disk": "seedmacos:storage",
    "tiling": "seedmacos:windowtiling",
    "window tiling": "seedmacos:windowtiling",
    "timemachine": "seedx:timemachine",
    "time machine": "seedx:timemachine",
    "spotlight": "seedx:spotlight",
    "icloud": "seedx:icloud",
    "finder": "seedx:finder",
    "safari": "seedx:safari",
    "battery": "seedx:battery",
    "charging": "seedx:charging",
    "thermal": "seedx:thermal",
    "fans": "seedx:thermal",
    "usb": "seedx:usb",
    "thunderbolt": "seedx:usb",
    "keyboard": "seedx:textinput",
    "security": "seedx:security",
    "ai": "seed:appleintelligence",
    "apple intelligence": "seed:appleintelligence",
}

TYPE_ALIASES: Dict[str, str] = {
    "bug": "Serious Bug",
    "incorrect": "Serious Bug",
    "unexpected": "Serious Bug",
    "serious bug": "Serious Bug",
    "incorrect/unexpected behavior": "Serious Bug",
    "crash": "Crash",
    "application crash": "Crash",
    "perf": "Application Performance",
    "performance": "Application Performance",
    "slow": "Application Performance",
    "unresponsive": "Application Performance",
    "hang": "Application Performance",
    "cpu": "Application Performance",
    "application performance": "Application Performance",
    "application slow/unresponsive": "Application Performance",
    "suggestion": "Enhancement Request",
    "enhancement": "Enhancement Request",
    "feature": "Enhancement Request",
    "enhancement request": "Enhancement Request",
}


@dataclass
class FormInfo:
    name: str
    platform: str
    tat: str
    bug_form_pk: Optional[int] = None


@dataclass
class ChoiceInfo:
    value: str
    title: str


@dataclass
class QuestionInfo:
    role: str
    text: str
    answer_type: int
    required: bool
    conditional: bool
    choices: List[ChoiceInfo] = field(default_factory=list)
    conditions: Optional[List[Any]] = None


def _to_py(obj: Any) -> Any:
    if isinstance(obj, (str, bytes, int, float, bool)) or obj is None:
        return obj
    if isinstance(obj, dict):
        return {str(k): _to_py(v) for k, v in obj.items()}
    if hasattr(obj, "__iter__"):
        return [_to_py(v) for v in obj]
    return str(obj)


_FBCORE_CACHE: Optional[Tuple[Any, Any, Any, Any]] = None
_FBCORE_TRIED = False


def _get_feedbackcore_unarchiver() -> Optional[Tuple[Any, Any, Any, Any]]:
    global _FBCORE_CACHE, _FBCORE_TRIED
    if _FBCORE_TRIED:
        return _FBCORE_CACHE
    _FBCORE_TRIED = True
    try:
        import objc
        from Foundation import NSArray, NSData, NSDictionary, NSKeyedUnarchiver, NSNumber, NSSet, NSString

        objc.loadBundle(
            "FeedbackCore",
            globals(),
            bundle_path="/System/Library/PrivateFrameworks/FeedbackCore.framework",
        )
        FBKQuestionChoice = objc.lookUpClass("FBKQuestionChoice")
        choices_classes = NSSet.setWithArray_([NSArray, FBKQuestionChoice, NSString, NSNumber, NSDictionary])
        conds_classes = NSSet.setWithArray_([NSArray, NSDictionary, NSString, NSNumber])
        _FBCORE_CACHE = (NSData, NSKeyedUnarchiver, choices_classes, conds_classes)
    except Exception:
        _FBCORE_CACHE = None
    return _FBCORE_CACHE


def _decode_choices_blob(blob: Optional[bytes]) -> List[ChoiceInfo]:
    if not blob:
        return []
    fc = _get_feedbackcore_unarchiver()
    if fc is None:
        return []
    try:
        NSData, NSKeyedUnarchiver, choices_classes, _ = fc
        data = NSData.dataWithBytes_length_(blob, len(blob))
        choices, err = NSKeyedUnarchiver.unarchivedObjectOfClasses_fromData_error_(choices_classes, data, None)
        if err or not choices:
            return []
        result: List[ChoiceInfo] = []
        for c in choices:
            val = str(c.value()) if c.value() is not None else ""
            title = str(c.title()) if c.title() is not None else ""
            if val == "-1":
                continue
            result.append(ChoiceInfo(value=val, title=title))
        return result
    except Exception:
        return []


def _decode_conditions_blob(blob: Optional[bytes]) -> Optional[List[Any]]:
    if not blob:
        return None
    fc = _get_feedbackcore_unarchiver()
    if fc is None:
        return None
    try:
        NSData, NSKeyedUnarchiver, _, conds_classes = fc
        data = NSData.dataWithBytes_length_(blob, len(blob))
        decoded, err = NSKeyedUnarchiver.unarchivedObjectOfClasses_fromData_error_(conds_classes, data, None)
        if err or not decoded:
            return None
        py = _to_py(decoded)
        return py if isinstance(py, list) else None
    except Exception:
        return None


def eval_conditions(node: Any, answers: Dict[str, str]) -> bool:
    """Evaluate a Feedback Assistant ZCONDITIONS AST (:==, :!=, :and, :or) against an answers dict."""
    if not node:
        return True
    if not isinstance(node, list):
        return True

    # Single wrapped expression: [ [":area", ":==", "seedx:finder"] ]
    if len(node) == 1:
        return eval_conditions(node[0], answers)

    # Leaf comparison: [":role", ":==" | ":!=", "expected"]
    if len(node) == 3 and isinstance(node[0], str) and node[1] in (":==", ":!="):
        role, op, expected = node[0], node[1], str(node[2])
        actual = answers.get(role)
        if op == ":==":
            return actual is not None and str(actual) == expected
        # For :!=, Feedback Assistant requires the referenced question to be answered and not equal,
        # except when checking top-level exclusions against an already-known :area / :type_req
        if actual is None:
            return False if role in (":area",) else True
        return str(actual) != expected

    # Compound boolean chain: [expr0, ":and"|":or", expr1, ":and"|":or", expr2, ...]
    if len(node) >= 3 and isinstance(node[1], str) and node[1] in (":and", ":or"):
        # Evaluate :and tighter than :or
        or_groups: List[List[Any]] = [[]]
        i = 0
        while i < len(node):
            or_groups[-1].append(node[i])
            if i + 1 < len(node):
                op = node[i + 1]
                if op == ":or":
                    or_groups.append([])
            i += 2
        return any(all(eval_conditions(term, answers) for term in group) for group in or_groups)

    return True


def load_bundle_mapping(path: str = BUNDLE_MAPPING_PATH) -> Dict[str, str]:
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return {str(k): str(v) for k, v in data.items()}
    except Exception:
        return {}


class FeedbackCatalog:
    """Read-only interface to Feedback Assistant's local form definitions."""

    def __init__(self, db_path: str = FEEDBACK_DB_PATH) -> None:
        self.db_path = db_path
        self._bundle_map = load_bundle_mapping()

    def _connect(self) -> Optional[sqlite3.Connection]:
        if not os.path.exists(self.db_path):
            return None
        try:
            uri = f"file:{urllib.parse.quote(self.db_path)}?mode=ro"
            return sqlite3.connect(uri, uri=True)
        except Exception:
            return None

    def list_forms(self) -> List[FormInfo]:
        con = self._connect()
        if con is not None:
            try:
                rows = con.execute(
                    "SELECT ZNAME, ZPLATFORM, ZTAT, ZBUGFORM FROM ZBUGFORMSTUB ORDER BY ZPLATFORM, ZNAME"
                ).fetchall()
                if rows:
                    return [
                        FormInfo(name=r[0] or "", platform=r[1] or "", tat=r[2] or "", bug_form_pk=r[3])
                        for r in rows
                        if r[2]
                    ]
            except Exception:
                pass
            finally:
                con.close()

        seen = set()
        out = []
        for alias, (tat, name) in BUILTIN_FORMS.items():
            if tat not in seen:
                seen.add(tat)
                out.append(FormInfo(name=name, platform=alias, tat=tat))
        return out

    def resolve_form_identifier(self, platform_or_tat: str) -> str:
        raw = platform_or_tat.strip()
        key = raw.lower()
        forms = self.list_forms()

        for f in forms:
            if f.tat.lower() == key:
                return f.tat

        if key in BUILTIN_FORMS:
            return BUILTIN_FORMS[key][0]

        for f in forms:
            if f.name.lower() == key or f.platform.lower() == key:
                return f.tat
        for f in forms:
            if key in f.name.lower():
                return f.tat

        return raw

    def _find_form_pk(self, con: sqlite3.Connection, form_identifier: str) -> Optional[int]:
        row = con.execute(
            "SELECT ZBUGFORM FROM ZBUGFORMSTUB WHERE LOWER(ZTAT) = LOWER(?) AND ZBUGFORM IS NOT NULL LIMIT 1",
            (form_identifier,),
        ).fetchone()
        if row and row[0] is not None:
            return int(row[0])
        if "macos" in form_identifier.lower():
            row = con.execute(
                "SELECT Z_PK FROM ZBUGFORM WHERE LOWER(ZPLATFORM) = 'macos' OR ZNAME LIKE '%macOS%' LIMIT 1"
            ).fetchone()
            if row:
                return int(row[0])
        return None

    def is_form_cached(self, form_identifier: str) -> bool:
        con = self._connect()
        if con is None:
            return False
        try:
            return self._find_form_pk(con, form_identifier) is not None
        finally:
            con.close()

    def list_questions(
        self, form_identifier: str = "public.macos", role_filter: Optional[str] = None
    ) -> List[QuestionInfo]:
        con = self._connect()
        if con is None:
            return []
        try:
            pk = self._find_form_pk(con, form_identifier)
            if pk is None:
                return []
            rows = con.execute(
                """
                SELECT q.ZROLE, q.ZTEXT, q.ZANSWERTYPE, q.ZREQUIRED, q.ZCONDITIONAL, q.ZCHOICES, q.ZCONDITIONS
                FROM ZQUESTION q
                JOIN ZQUESTIONGROUP g ON q.ZQUESTIONGROUP = g.Z_PK
                WHERE g.ZBUGFORM = ?
                ORDER BY g.ZSORTORDER, q.ZSORTORDER
                """,
                (pk,),
            ).fetchall()
            out: List[QuestionInfo] = []
            flt = role_filter.lower() if role_filter else None
            for role, text, atype, req, cond, c_blob, cond_blob in rows:
                role_s = role or ""
                text_s = text or ""
                if flt and flt not in role_s.lower() and flt not in text_s.lower():
                    continue
                out.append(
                    QuestionInfo(
                        role=role_s,
                        text=text_s,
                        answer_type=int(atype or 0),
                        required=bool(req),
                        conditional=bool(cond),
                        choices=_decode_choices_blob(c_blob),
                        conditions=_decode_conditions_blob(cond_blob),
                    )
                )
            return out
        except Exception:
            return []
        finally:
            con.close()

    def visible_questions(
        self, form_identifier: str, answers: Dict[str, str]
    ) -> List[QuestionInfo]:
        """Return all questions that are visible for the given form and answers (evaluating ZCONDITIONS)."""
        all_qs = self.list_questions(form_identifier=form_identifier)
        out: List[QuestionInfo] = []
        for q in all_qs:
            if not q.conditional:
                out.append(q)
            elif q.conditions is not None and eval_conditions(q.conditions, answers):
                out.append(q)
        return out

    def list_choices(self, role: str, form_identifier: str = "public.macos") -> List[ChoiceInfo]:
        con = self._connect()
        if con is None:
            return []
        try:
            pk = self._find_form_pk(con, form_identifier)
            if pk is not None:
                row = con.execute(
                    """
                    SELECT q.ZCHOICES
                    FROM ZQUESTION q
                    JOIN ZQUESTIONGROUP g ON q.ZQUESTIONGROUP = g.Z_PK
                    WHERE g.ZBUGFORM = ? AND q.ZROLE = ?
                    LIMIT 1
                    """,
                    (pk, role),
                ).fetchone()
            else:
                row = con.execute(
                    "SELECT ZCHOICES FROM ZQUESTION WHERE ZROLE = ? LIMIT 1", (role,)
                ).fetchone()
            return _decode_choices_blob(row[0]) if row else []
        except Exception:
            return []
        finally:
            con.close()

    def resolve_area(
        self,
        area: Optional[str] = None,
        bundle_id: Optional[str] = None,
        form_identifier: str = "public.macos",
    ) -> Optional[str]:
        if bundle_id and not area:
            mapped = self._bundle_map.get(bundle_id)
            if mapped:
                return mapped

        if not area:
            return None

        raw = area.strip()
        low = raw.lower()

        if ":" in raw and " " not in raw:
            return raw

        if low in AREA_ALIASES and form_identifier.lower() == "public.macos":
            return AREA_ALIASES[low]

        choices = self.list_choices(":area", form_identifier=form_identifier)
        if choices:
            for c in choices:
                if c.value.lower() == low or c.title.strip().lstrip("\u200c").lower() == low:
                    return c.value
            for c in choices:
                if ":" in c.value and c.value.split(":", 1)[1].lower() == low:
                    return c.value
            matches = [c for c in choices if low in c.title.lower()]
            if matches:
                matches.sort(key=lambda c: len(c.title))
                return matches[0].value

        for v in self._bundle_map.values():
            if v.lower() == low or (":" in v and v.split(":", 1)[1].lower() == low):
                return v

        return raw

    def resolve_type(self, issue_type: Optional[str], form_identifier: str = "public.macos") -> Optional[str]:
        if not issue_type:
            return None
        raw = issue_type.strip()
        low = raw.lower()
        if low in TYPE_ALIASES:
            return TYPE_ALIASES[low]

        choices = self.list_choices(":type_req", form_identifier=form_identifier)
        for c in choices:
            if c.value.lower() == low or c.title.strip().lower() == low:
                return c.value
        for c in choices:
            if low in c.title.lower() or low in c.value.lower():
                return c.value
        return raw

    def resolve_question_choice(
        self, role: str, answer: str, form_identifier: str = "public.macos"
    ) -> str:
        raw = answer.strip()
        low = raw.lower()
        choices = self.list_choices(role, form_identifier=form_identifier)
        if not choices:
            return raw
        for c in choices:
            if c.value.lower() == low or c.title.strip().lower() == low:
                return c.value
        for c in choices:
            if low in c.title.lower():
                return c.value
        return raw
