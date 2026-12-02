"""Appeal intake scheduling on top of the mounted duty tape.

This module is the "申诉排期口" (appeal scheduling mouth) added to the duty
terminal.  It keeps one boundary throughout:

* people, qualifications, slot assignments, door sign-in and previously
  handled cases are read from the **actually mounted** duty/contacts tables
  (or an explicitly registered operational schedule), never from a previous
  paper roster nor from fragments still sitting in the staging area;
* the public number screen shows only *named case ids and available windows*;
* the reviewer desk may, after an ownership/token check, resolve which real
  people hold a booking, the qualifications each brings, and the exact
  recusal basis for anybody excluded.

Two legal reservation strategies are supported:

``hold``    The main reviewer and every legally substitutable standby are
            sealed into the booking up front.  A reserved standby consumes a
            window slot, so the number of cases that can run in the same
            slot goes down (``占用备用名额会使同拍可办案数下降``).

``release`` The desk keeps the main reviewer but does **not** hold a standby;
            near the sign-in cut-off it back-fills from the then-verified, still
            free and legally eligible people.  This runs more ordinary cases
            day to day.  If by the cut-off the候补 are all taken or recused,
            the desk leaves a recusal-respecting *deferral* receipt instead of
            quietly forcing in an ineligible person.

Both strategies share these invariants:

* one person may hold at most one case in the same slot
  (``同一人同一拍只能办一案``);
* a case is only *completed* when both required qualifications
  (``read`` and ``verify``) are covered by two distinct, independent people
  who have not handled the original case (``两席不能由一个人兼任``);
* an already-processed booking is never reassigned to another候补
  (``既办的案不得被挪走给另一候补``);
* the public screen keeps the original-handler field blank so it never reveals
  *which* former handler a recusal targets.

All decisions are appended to the terminal's existing tamper-evident hash
chain ledger through :meth:`RecoveryTerminal.record_event`.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Sequence, Set

from .canonical import canonical_bytes, sha256_bytes, short_id
from .query import QueryEndpoint
from .receiver import RecoveryTerminal, _atomic_write_json, _load_json
from .sealer import ReceiptError, TestSealer

READ = "read"
VERIFY = "verify"
QUALIFICATIONS = (READ, VERIFY)


class AppealError(RuntimeError):
    """Raised when an intake request violates a scheduling invariant."""

LOCATION_SCHEMA = "duty-tape.location-schedule/v1"
BOOKING_SCHEMA = "duty-appeal.bookings/v1"
CASE_SCHEMA = "duty-appeal.cases/v1"
BOOKING_REVOCATION_SCHEMA = "duty-tape.booking-revocation/v1"

# Internal statuses.  Terminal ones release their windows; provisional ones
# hold them until resolved.
STATUS_CREATED = "created"
STATUS_ON_DUTY = "on_duty"       # both seats covered by two distinct people
STATUS_PROMOTED = "promoted"     # standby substituted for an absent main
STATUS_AWAITING = "awaiting"     # main absent, still waiting before cut-off
STATUS_EXTENDED = "extended"     # deferral receipt at/after cut-off
STATUS_BLOCKED = "blocked"       # structurally impossible (e.g. double seat)
STATUS_CANCELLED = "cancelled"

_HOLDING = {STATUS_CREATED, STATUS_AWAITING, STATUS_ON_DUTY}
_RELEASING = {STATUS_EXTENDED, STATUS_BLOCKED, STATUS_CANCELLED}


# --------------------------------------------------------------------------
# normalisation helpers
# --------------------------------------------------------------------------


def _norm(value: Any) -> str:
    return str(value or "").strip()


def _cf(value: Any) -> str:
    return _norm(value).casefold()


def _truthy(value: Any) -> bool:
    return _cf(value) in {
        "1", "true", "yes", "y", "on", "t", "是", "在场", "已到", "签到",
        "signed", "present", "checked", "checked_in", "arrived",
    }


def _norm_slot(value: Any) -> str:
    token = _cf(value)
    aliases = {
        "pm": "pm", "afternoon": "pm", "下午": "pm", "下午班": "pm", "申": "pm",
        "am": "am", "morning": "am", "上午": "am", "上午班": "am",
        "day": "day", "白班": "day", "日班": "day", "中午": "noon", "noon": "noon",
        "night": "night", "夜间": "night", "夜班": "night", "晚上": "night",
    }
    return aliases.get(token, token)


_CRED_ALIASES = {
    "read": READ, "reader": READ, "reading": READ, "review": READ,
    "解读": READ, "审读": READ, "阅卷": READ, "阅": READ, "r": READ,
    "verify": VERIFY, "verifier": VERIFY, "verification": VERIFY, "check": VERIFY,
    "核验": VERIFY, "复核": VERIFY, "校验": VERIFY, "核": VERIFY, "v": VERIFY,
}

_INACTIVE = {
    "inactive", "off", "left", "absent", "out", "retired", "suspended",
    "休假", "离岗", "退出", "停职", "缺席",
}


def _parse_credentials(row: Mapping[str, Any]) -> Set[str]:
    tokens: List[str] = []

    def absorb(value: Any) -> None:
        if value is None or value == "":
            return
        if isinstance(value, (list, tuple, set)):
            for item in value:
                absorb(item)
            return
        text = str(value)
        for part in text.replace(";", "|").replace("/", "|").replace(",", "|").split("|"):
            part = part.strip()
            if part:
                tokens.append(part.casefold())

    for key in ("credentials", "qualifications", "qualification", "certs", "certs_list", "roles"):
        absorb(row.get(key))
    for key, role in (
        ("can_read", READ), ("can_verify", VERIFY),
        ("read", READ), ("verify", VERIFY),
        ("reader", READ), ("verifier", VERIFY),
    ):
        if key in row and _truthy(row.get(key)):
            tokens.append(role)
    out: Set[str] = set()
    for token in tokens:
        if token in _CRED_ALIASES:
            out.add(_CRED_ALIASES[token])
    return out


def _split_tokens(value: Any) -> List[str]:
    if value is None or value == "":
        return []
    if isinstance(value, (list, tuple, set)):
        return [_norm(v) for v in value if _norm(v)]
    text = str(value)
    for sep in ("|", ";", ","):
        text = text.replace(sep, "|")
    return [_norm(p) for p in text.split("|") if _norm(p)]


def _parse_dt(value: Any) -> datetime | None:
    if not value:
        return None
    text = str(value).strip().replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def _comparable(a: datetime | None, b: datetime | None) -> tuple[datetime | None, datetime | None]:
    if a is None or b is None:
        return a, b
    if a.tzinfo is not None and b.tzinfo is None:
        return a.replace(tzinfo=None), b
    if a.tzinfo is None and b.tzinfo is not None:
        return a, b.replace(tzinfo=None)
    return a, b


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# --------------------------------------------------------------------------
# scheduler
# --------------------------------------------------------------------------


class AppealScheduler:
    """Appeal intake windows backed by the mounted duty tape."""

    def __init__(
        self,
        root: str | os.PathLike[str],
        *,
        terminal: RecoveryTerminal | None = None,
        sealer: TestSealer | None = None,
        clock=None,
        reviewer_token: str | None = None,
        endpoint: QueryEndpoint | None = None,
    ) -> None:
        self.root = Path(root)
        self.sealer = sealer or (terminal.sealer if terminal else TestSealer())
        self.terminal = terminal or RecoveryTerminal(self.root, sealer=self.sealer)
        self.endpoint = endpoint or QueryEndpoint(self.root, terminal=self.terminal)
        self._clock = clock or getattr(self.terminal, "clock", None) or _now_iso
        self.state_dir = self.root / "appeal"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.schedules_path = self.state_dir / "schedules.json"
        self.bookings_path = self.state_dir / "bookings.json"
        self.cases_path = self.state_dir / "cases.json"
        self.auth_path = self.state_dir / "auth.json"
        if reviewer_token:
            self.set_reviewer_token(reviewer_token)

    # ---------------------------------------------------------------- clock
    def _now(self) -> str:
        return str(self._clock())

    def now_dt(self) -> datetime:
        return _parse_dt(self._now()) or datetime.now(timezone.utc)

    # ----------------------------------------------------------- persistence
    def _load_schedules(self) -> Dict[str, Any]:
        data = _load_json(self.schedules_path, {"schema": LOCATION_SCHEMA, "schedules": {}})
        if not isinstance(data, dict):
            return {"schema": LOCATION_SCHEMA, "schedules": {}}
        data.setdefault("schedules", {})
        return data

    def _load_bookings(self) -> List[Dict[str, Any]]:
        data = _load_json(self.bookings_path, {"schema": BOOKING_SCHEMA, "bookings": []})
        if isinstance(data, list):
            return data
        return list(data.get("bookings", []))

    def _save_bookings(self, bookings: Sequence[Dict[str, Any]]) -> None:
        _atomic_write_json(self.bookings_path, {"schema": BOOKING_SCHEMA, "bookings": list(bookings)})

    def _load_cases(self) -> Dict[str, Any]:
        data = _load_json(self.cases_path, {"schema": CASE_SCHEMA, "cases": {}})
        if not isinstance(data, dict):
            return {"schema": CASE_SCHEMA, "cases": {}}
        data.setdefault("cases", {})
        return data

    def _save_cases(self, cases: Dict[str, Any]) -> None:
        _atomic_write_json(self.cases_path, {"schema": CASE_SCHEMA, "cases": cases})

    # -------------------------------------------------------- schedule input
    def register_schedule(
        self,
        schedule: Mapping[str, Any],
        *,
        date: str | None = None,
        require_seal: bool = False,
    ) -> Dict[str, Any]:
        """Register operational data for one date.

        ``schedule`` may carry ``staff`` explicitly; otherwise staff and qualifications
        come from the *actually mounted* duty table.  Optional keys include
        ``original_cases`` (who handled which original case), ``windows`` /
        ``windows_by_slot``, ``deadlines`` / ``signin_deadline``, ``slots`` and
        ``reservation_config``.  A sealed receipt is verified first.
        """
        payload = dict(schedule)
        if isinstance(payload.get("mac"), str) or "sealer_id" in payload:
            try:
                verified = self.sealer.verify(payload)
            except ReceiptError as e:
                raise AppealError(f"location schedule seal invalid: {e}") from e
            if verified.get("schema") != LOCATION_SCHEMA:
                raise AppealError("not a location schedule receipt")
            payload = verified
        elif require_seal:
            raise AppealError("location schedule must be sealed")

        sched_date = _norm(date or payload.get("date"))
        if not sched_date:
            raise AppealError("a date is required to register a schedule")
        store = self._load_schedules()
        entry = dict(payload)
        entry["date"] = sched_date
        entry["digest"] = sha256_bytes(
            canonical_bytes({k: v for k, v in entry.items() if k != "digest"})
        )
        store["schedules"][sched_date] = entry
        _atomic_write_json(self.schedules_path, store)
        self.terminal.record_event(
            "appeal_schedule_registered",
            date=sched_date,
            digest=entry["digest"],
            staff_source="explicit" if entry.get("staff") else "mounted_duty",
        )
        return entry

    register_location_schedule = register_schedule

    def schedule(self, date: str) -> Dict[str, Any] | None:
        return self._load_schedules()["schedules"].get(date)

    def schedules(self) -> Dict[str, Any]:
        return self._load_schedules()["schedules"]

    # ------------------------------------------------------------- staff view
    def _mounted_rows(self, date: str) -> List[Dict[str, Any]]:
        try:
            return list(self.endpoint.duty_records(date)["rows"])
        except Exception:  # noqa: BLE001 - an explicit schedule may not mount a tape
            return []

    def _staff_rows(self, date: str, slot: str, schedule: Mapping[str, Any] | None) -> List[Dict[str, Any]]:
        explicit = (schedule or {}).get("staff")
        rows: List[Dict[str, Any]] = []
        if explicit:
            for item in explicit:
                if not isinstance(item, Mapping):
                    continue
                item_date = item.get("date")
                if item_date and _norm(item_date) != _norm(date):
                    continue
                item_slot = item.get("slot", item.get("shift"))
                if item_slot and _norm_slot(item_slot) != _norm_slot(slot):
                    continue
                rows.append(dict(item))
            return rows
        for row in self._mounted_rows(date):
            row_slot = row.get("slot", row.get("shift", row.get("period")))
            if row_slot and _norm_slot(row_slot) != _norm_slot(slot):
                continue
            rows.append(dict(row))
        return rows

    @staticmethod
    def _person_id(record: Mapping[str, Any]) -> str:
        return _norm(record.get("person_id") or record.get("id") or record.get("staff_id"))

    @staticmethod
    def _person_name(record: Mapping[str, Any]) -> str:
        return _norm(record.get("name") or record.get("abbreviation") or record.get("abbr"))

    def _people(
        self,
        date: str,
        slot: str,
        schedule: Mapping[str, Any] | None,
        *,
        slot_only: bool = True,
    ) -> Dict[str, Dict[str, Any]]:
        """Enabled people for ``date`` keyed by ``person_id``.

        ``slot_only=True`` restricts to the given slot (the live roster for
        that 拍).  ``slot_only=False`` merges every enabled row for the date,
        which is what a *sealed* standby may be called in from (a compliant
        standby can come from another shift; the one-case-per-slot rule is
        still enforced at booking time).
        """
        rows: List[Dict[str, Any]] = []
        if not slot_only:
            explicit = (schedule or {}).get("staff")
            if explicit:
                rows = [dict(i) for i in explicit if isinstance(i, Mapping)
                        and (not i.get("date") or _norm(i.get("date")) == _norm(date))]
            else:
                rows = [dict(r) for r in self._mounted_rows(date)]
        else:
            rows = self._staff_rows(date, slot, schedule)

        out: Dict[str, Dict[str, Any]] = {}
        for record in rows:
            pid = self._person_id(record)
            if not pid:
                continue
            status = _cf(record.get("status"))
            signed = True
            for key in ("signed_in", "checked_in", "checkedin", "checked", "present", "signin"):
                if key in record:
                    signed = _truthy(record.get(key))
                    break
            creds = _parse_credentials(record)
            handled = {_norm(c) for c in _split_tokens(
                record.get("handled_cases") or record.get("cases")
                or record.get("original_cases") or record.get("history")
            )}
            recused = {_norm(c) for c in _split_tokens(
                record.get("recused_for") or record.get("recuse_cases")
                or record.get("must_recuse")
            )}
            if pid in out:
                # Merge multiple slot rows for the same person.
                existing = out[pid]
                existing["_credentials"] |= creds
                existing["_handled"] |= handled
                existing["_recused_for"] |= recused
                existing["_signed_in"] = existing["_signed_in"] or signed
                existing["_active"] = existing["_active"] or status not in _INACTIVE
                continue
            entry = dict(record)
            entry["_active"] = status not in _INACTIVE
            entry["_signed_in"] = signed
            entry["_credentials"] = creds
            entry["_handled"] = handled
            entry["_recused_for"] = recused
            out[pid] = entry
        return out

    # ------------------------------------------------------------- recusal
    def _case_handlers(self, schedule: Mapping[str, Any] | None, case_id: str) -> Set[str]:
        handlers: Set[str] = set()
        original = (schedule or {}).get("original_cases")
        if original is None:
            return handlers
        if isinstance(original, Mapping):
            for key, value in original.items():
                if _cf(key) == _cf(case_id) or _norm(key) == _norm(case_id):
                    handlers.update(_norm(p) for p in _split_tokens(value))
        elif isinstance(original, Sequence) and not isinstance(original, (str, bytes)):
            for item in original:
                if isinstance(item, Mapping):
                    scase = item.get("case_id") or item.get("case")
                    if scase and _norm(scase) == _norm(case_id):
                        handlers.update(_norm(p) for p in _split_tokens(
                            item.get("handled_by") or item.get("handlers") or item.get("person_id")
                        ))
                else:
                    for token in _split_tokens(item):
                        if ":" in token:
                            c, p = token.split(":", 1)
                            if _norm(c) == _norm(case_id):
                                handlers.add(_norm(p))
        return handlers

    def _recusal_basis(
        self,
        person: Mapping[str, Any],
        case_id: str,
        schedule: Mapping[str, Any] | None,
    ) -> List[str]:
        reasons: List[str] = []
        pid = self._person_id(person)
        if _norm(case_id) in {_norm(c) for c in person.get("_recused_for", set())}:
            reasons.append(f"{pid} declared recusal for original case {case_id}")
        if _norm(case_id) in {_norm(c) for c in person.get("_handled", set())}:
            reasons.append(f"{pid} previously handled original case {case_id}")
        if pid and pid in self._case_handlers(schedule, case_id):
            reasons.append(f"{pid} is recorded as a handler of original case {case_id}")
        return reasons

    # --------------------------------------------------------- capacities
    def _windows(self, schedule: Mapping[str, Any] | None, slot: str) -> int:
        schedule = schedule or {}
        by_slot = schedule.get("windows_by_slot")
        if isinstance(by_slot, Mapping):
            for key, value in by_slot.items():
                if _norm_slot(key) == _norm_slot(slot):
                    try:
                        return max(0, int(value))
                    except (TypeError, ValueError):
                        break
        try:
            return max(0, int(schedule.get("windows", 1)))
        except (TypeError, ValueError):
            return 1

    def _deadline(self, schedule: Mapping[str, Any] | None, slot: str) -> tuple[str | None, int]:
        schedule = schedule or {}
        near = 15
        try:
            near = int(schedule.get("near_deadline_minutes", near))
        except (TypeError, ValueError):
            pass
        deadlines = schedule.get("deadlines")
        if isinstance(deadlines, Mapping):
            for key, value in deadlines.items():
                if _norm_slot(key) == _norm_slot(slot):
                    return (str(value) if value else None), near
        value = schedule.get("signin_deadline") or schedule.get("deadline") or schedule.get("slot_deadline")
        return (str(value) if value else None), near

    # ----------------------------------------------- booking storage helpers
    def _find_booking(self, case_id: str) -> Dict[str, Any] | None:
        for booking in self._load_bookings():
            if booking.get("case_id") == case_id:
                return booking
        return None

    @staticmethod
    def _base_ids(booking: Mapping[str, Any]) -> List[str]:
        base = booking.get("base") or {}
        return [p for p in (_norm(base.get(READ)), _norm(base.get(VERIFY))) if p]

    def _declared_standby(self, booking: Mapping[str, Any]) -> List[str]:
        out: List[str] = []
        for pid in booking.get("standby", []) or []:
            pid = _norm(pid)
            if pid and pid not in out:
                out.append(pid)
        return out

    def _resources_of(self, booking: Mapping[str, Any]) -> Dict[str, int]:
        """How many windows this booking currently holds (base + reserved standby)."""
        status = booking.get("status")
        if status in _RELEASING:
            return {"base": 0, "standby": 0}
        base = 1 if (self._base_ids(booking) or booking.get("expect_case")) else 0
        standby = 0
        if booking.get("config") == "hold" and status in _HOLDING | {STATUS_PROMOTED}:
            standby = 0 if status == STATUS_PROMOTED else len(self._declared_standby(booking))
        if status == STATUS_PROMOTED:
            base = 1
        return {"base": base, "standby": standby}

    def _occupants_of(self, booking: Mapping[str, Any]) -> Set[str]:
        status = booking.get("status")
        if status in _RELEASING:
            return set()
        if status == STATUS_PROMOTED:
            assigned = booking.get("assigned") or {}
            return {p for p in assigned.values() if p}
        ids = self._base_ids(booking)
        if booking.get("config") == "hold":
            ids = ids + self._declared_standby(booking)
        return set(ids)

    def _slot_usage(
        self,
        date: str,
        slot: str,
        *,
        exclude_case: str | None = None,
    ) -> tuple[Dict[str, int], Set[str]]:
        resources = {"base": 0, "standby": 0}
        occupants: Set[str] = set()
        for booking in self._load_bookings():
            if booking.get("date") != date or _norm_slot(booking.get("slot")) != _norm_slot(slot):
                continue
            if exclude_case and booking.get("case_id") == exclude_case:
                continue
            res = self._resources_of(booking)
            resources["base"] += res["base"]
            resources["standby"] += res["standby"]
            occupants |= self._occupants_of(booking)
        return resources, occupants

    def available_windows(self, date: str, slot: str, *, exclude_case: str | None = None) -> int:
        windows = self._windows(self.schedule(date), slot)
        used, _ = self._slot_usage(date, slot, exclude_case=exclude_case)
        return max(0, windows - used["base"] - used["standby"])

    # ----------------------------------------------------------- open a case
    def open_case(
        self,
        case_id: str,
        *,
        date: str,
        slot: str | None = None,
        original_case_id: str | None = None,
        base: Mapping[str, Any] | None = None,
        standby: Iterable[str] | None = None,
        strategy: str | None = None,
        reserve: bool | None = None,
        absent: Iterable[str] | None = None,
        schedule: Mapping[str, Any] | None = None,
        staff: Iterable[Mapping[str, Any]] | None = None,
        windows: int | None = None,
        deadline: str | None = None,
        original_cases: Mapping[str, Any] | None = None,
        register: bool | None = None,
    ) -> Dict[str, Any]:
        """Accept an appeal intake request and provisionally schedule it.

        ``base`` maps ``read``/``verify`` to person ids.  ``standby`` is the
        sealed備員 list when the strategy is ``hold``.  ``strategy`` (or
        ``reserve=True/False``) selects ``hold`` vs ``release``; the schedule's
        ``reservation_config`` is used when neither is given.
        """
        case_id = _norm(case_id)
        if not case_id:
            raise AppealError("case_id is required")
        if self._find_booking(case_id) is not None:
            raise AppealError(f"case {case_id!r} is already scheduled")

        # Merge an explicitly supplied operational schedule (staff/windows/deadline)
        # and persist it, so evaluation always reads one authoritative view.
        extras = {
            "staff": list(staff) if staff is not None else None,
            "windows": windows,
            "signin_deadline": deadline if deadline is not None else None,
            "original_cases": dict(original_cases) if original_cases is not None else None,
        }
        if schedule is not None or any(v is not None for v in extras.values()):
            merged = dict(schedule or self.schedule(date) or {})
            if "mac" not in merged and "sealer_id" not in merged:
                for key, value in extras.items():
                    if value is not None:
                        merged[key] = value
            if register is None:
                register = True
            if register or self.schedule(date) is None:
                self.register_schedule(merged, date=date)

        schedule = self.schedule(date)
        slot_val = _norm(slot or (schedule or {}).get("default_slot") or "pm")
        slot_key = _norm_slot(slot_val)
        original = _norm(original_case_id or case_id)

        base_map = dict(base or {})
        read_id = _norm(base_map.get(READ) or base_map.get("解读"))
        verify_id = _norm(base_map.get(VERIFY) or base_map.get("核验"))
        base_norm = {READ: read_id, VERIFY: verify_id}

        standby_ids: List[str] = []
        for pid in standby or []:
            pid = _norm(pid)
            if pid and pid not in standby_ids:
                standby_ids.append(pid)
        standby_ids = [p for p in standby_ids if p not in {read_id, verify_id}]

        if strategy is None:
            if reserve is None:
                strategy = (schedule or {}).get("reservation_config", "hold")
            else:
                strategy = "hold" if reserve else "release"
        strategy = _cf(strategy)
        if strategy not in ("hold", "release"):
            raise AppealError(f"unknown reservation strategy {strategy!r}")

        # The counter checks whether the slot is already full before issuing a
        # number ("核对当晚已经约满的时间").  A ``hold`` booking also reserves a
        # window for each sealed standby, so it needs base + standby capacity.
        needed = 1 + (len(standby_ids) if strategy == "hold" else 0)
        if self.available_windows(date, slot_key) < needed:
            raise AppealError(f"slot {slot_key} on {date} is already full")

        deadline_val, near = self._deadline(schedule, slot_key)
        booking: Dict[str, Any] = {
            "case_id": case_id,
            "original_case_id": original,
            "date": date,
            "slot": slot_key,
            "slot_label": slot_val,
            "config": strategy,
            "base": base_norm,
            "standby": standby_ids,
            "absent": [_norm(p) for p in (absent or []) if _norm(p)],
            "status": STATUS_CREATED,
            "created_at": self._now(),
            "deadline": deadline_val,
            "near_deadline_minutes": near,
            "windows": self._windows(schedule, slot_key),
            "rosters": self._roster_refs(date, slot_key, schedule),
            "reservation": {
                "strategy": strategy,
                "standby_reserved": bool(strategy == "hold" and standby_ids),
            },
            "expect_case": bool(read_id or verify_id),
        }
        material = {
            "case_id": case_id,
            "date": date,
            "slot": slot_key,
            "base": base_norm,
            "standby": standby_ids,
            "config": strategy,
        }
        digest = sha256_bytes(canonical_bytes(material))
        booking["booking_id"] = digest
        booking["public_ref"] = short_id("appeal", 1, digest)

        bookings = self._load_bookings()
        bookings.append(booking)

        cases = self._load_cases()
        cases["cases"][case_id] = {
            "case_id": case_id,
            "date": date,
            "slot": slot_key,
            "original_case_id": original,
            "booking_id": booking["booking_id"],
            "public_ref": booking["public_ref"],
            "status": STATUS_CREATED,
            "created_at": booking["created_at"],
        }
        self._save_cases(cases)

        result = self._evaluate(booking)
        self._commit(booking, result, bookings, emit_open=True, previous=STATUS_CREATED)
        return self._reviewer_view(booking, result, authorized=False)

    # convenience aliases
    schedule_case = open_case
    accept_case = open_case
    open_appeal = open_case
    intake = open_case
    new_case = open_case

    def _roster_refs(self, date: str, slot: str, schedule: Mapping[str, Any] | None) -> Dict[str, Any]:
        refs: Dict[str, Any] = {"date": date, "slot": slot}
        try:
            entries = self.endpoint.duty_records(date)["entries"]
            refs["duty_digest"] = entries["duty"]["digest"]
            refs["lockers_digest"] = entries["lockers"]["digest"]
            contacts = entries.get("contacts")
            refs["contacts_digest"] = contacts["digest"] if contacts else None
        except Exception:  # noqa: BLE001
            refs["duty_digest"] = None
            refs["lockers_digest"] = None
            refs["contacts_digest"] = None
        if schedule and schedule.get("digest"):
            refs["schedule_digest"] = schedule["digest"]
        return refs

    # --------------------------------------------------------- evaluation
    def _evaluate(self, booking: Dict[str, Any]) -> Dict[str, Any]:
        date = booking["date"]
        slot = booking["slot"]
        schedule = self.schedule(date)
        original_case = booking.get("original_case_id") or booking["case_id"]
        people = self._people(date, slot, schedule)
        windows = self._windows(schedule, slot)
        used, occupied_elsewhere = self._slot_usage(date, slot, exclude_case=booking["case_id"])

        if booking.get("status") == STATUS_CANCELLED:
            return {
                "status": STATUS_CANCELLED, "complete": False,
                "assigned": {}, "partial_seats": [], "recusal_basis": {}, "standby_recusal": {},
                "reasons": ["booking cancelled"], "windows": windows,
                "available_windows": max(0, windows - used["base"] - used["standby"]),
                "deadline": booking.get("deadline"), "past_deadline": False,
            }

        now = self.now_dt()
        deadline_dt = _parse_dt(booking.get("deadline"))
        now_c, dl_c = _comparable(now, deadline_dt)
        past = bool(deadline_dt and now_c and dl_c and now_c >= dl_c)
        near_min = int(booking.get("near_deadline_minutes") or 0)
        near = bool(deadline_dt and now_c and dl_c and now_c >= (dl_c - timedelta(minutes=near_min)))

        reasons: List[str] = []
        recusal_basis: Dict[str, List[str]] = {}
        absent_ids = {_norm(p) for p in booking.get("absent", [])}
        base = booking.get("base") or {}
        read_id = _norm(base.get(READ))
        verify_id = _norm(base.get(VERIFY))

        # A single person may never fill both seats ("两席不能由一个人兼任").
        if read_id and verify_id and read_id == verify_id:
            reasons.append(f"{read_id} cannot fill both {READ} and {VERIFY} seats")

        def seat_state(role: str, pid: str) -> str:
            if not pid:
                return "absent"
            person = people.get(pid)
            if person is None or not person.get("_active"):
                return "absent"
            if role not in person.get("_credentials", set()):
                return "absent"
            if pid in absent_ids or pid in occupied_elsewhere:
                return "absent"
            if self._recusal_basis(person, original_case, schedule):
                if pid not in recusal_basis:
                    recusal_basis[pid] = self._recusal_basis(person, original_case, schedule)
                return "absent"
            # A main seat that never signed in counts as absent once the
            # sign-in cut-off has passed ("主岗签到截止").
            if past and not person.get("_signed_in", True):
                return "absent"
            return "filled"

        assigned: Dict[str, str] = {}
        partial: List[str] = []
        need_sub: List[str] = []
        seat_states = {READ: seat_state(READ, read_id), VERIFY: seat_state(VERIFY, verify_id)}
        for role in QUALIFICATIONS:
            pid = read_id if role == READ else verify_id
            if seat_states[role] == "filled":
                assigned[role] = pid
                partial.append(pid)
            elif seat_states[role] == "absent":
                need_sub.append(role)

        if reasons:  # structural impossibility
            return self._result(booking, STATUS_BLOCKED, False, reasons, {}, recusal_basis,
                                [], windows, used, past, near)

        if not need_sub:
            return self._result(booking, STATUS_ON_DUTY, True, reasons, assigned, recusal_basis,
                                partial, windows, used, past, near)

        # ---- substitution / back-fill from legally eligible people ---------
        chosen = list(assigned.values())
        standby_recused: Dict[str, List[str]] = {}
        alternate_people = self._people(date, slot, schedule, slot_only=False) if booking.get("config") == "hold" else None
        candidates = self._substitution_candidates(
            booking, people, schedule, original_case, occupied_elsewhere,
            recusal_basis, standby_recused, past, alternate_people=alternate_people,
        )
        for role in need_sub:
            pick = None
            for pid, person in candidates:
                if pid in chosen:
                    continue
                if role in person.get("_credentials", set()):
                    pick = pid
                    break
            if pick:
                assigned[role] = pick
                chosen.append(pick)
                partial.append(pick)

        missing = [r for r in need_sub if r not in assigned]
        if not missing and len(assigned) == 2 and len(set(assigned.values())) == 2:
            return self._result(booking, STATUS_PROMOTED, True, reasons, assigned, recusal_basis,
                                partial, windows, used, past, near, standby_recused,
                                note="main seat absent; legally substitutable備員 promoted")

        # Not enough eligible substitutes.
        if near or past:
            why = [f"no legally substitutable {role} person available at sign-in cut-off"
                   for role in missing]
            for pid, basis in standby_recused.items():
                why.extend(basis)
            return self._result(booking, STATUS_EXTENDED, False, reasons + (why or ["no eligible standby"]),
                                {}, recusal_basis, [], windows, used, past, near, standby_recused,
                                note="recusal-respecting deferral receipt")
        return self._result(booking, STATUS_AWAITING, False, reasons + ["main seat absent; awaiting substitute before cut-off"],
                            assigned, recusal_basis, partial, windows, used, past, near, standby_recused,
                            note="waiting for an eligible substitute before sign-in cut-off")

    def _substitution_candidates(
        self,
        booking: Mapping[str, Any],
        people: Mapping[str, Dict[str, Any]],
        schedule: Mapping[str, Any] | None,
        original_case: str,
        occupied_elsewhere: Set[str],
        recusal_basis: Dict[str, List[str]],
        standby_recused: Dict[str, List[str]],
        past_deadline: bool,
        *,
        alternate_people: Mapping[str, Dict[str, Any]] | None = None,
    ) -> List[tuple[str, Dict[str, Any]]]:
        """Eligible substitutes filtered by strategy and *currently verified* facts.

        ``hold`` only allows備員 sealed into the booking; ``release`` may use any
        still-active, still-free person of the slot (``当时已证实的余员``).
        ``alternate_people`` is the date-wide enabled table used for sealed
        standbys that live in another shift.
        """
        config = booking.get("config")
        if config == "hold":
            pool = self._declared_standby(booking)
            source: Mapping[str, Dict[str, Any]] = {**people, **(alternate_people or {})}
        else:
            base_ids = set(self._base_ids(booking))
            pool = [pid for pid in people if pid not in base_ids]
            source = people

        out: List[tuple[str, Dict[str, Any]]] = []
        for pid in pool:
            pid = _norm(pid)
            person = source.get(pid) or people.get(pid)
            if person is None or not person.get("_active"):
                continue
            if pid in occupied_elsewhere:
                continue
            if past_deadline and not person.get("_signed_in", True):
                continue
            basis = self._recusal_basis(person, original_case, schedule)
            if basis:
                standby_recused.setdefault(pid, basis)
                recusal_basis.setdefault(pid, basis)
                continue
            if not person.get("_credentials"):
                continue
            out.append((pid, person))
        return out

    def _result(
        self,
        booking: Mapping[str, Any],
        status: str,
        complete: bool,
        reasons: List[str],
        assigned: Dict[str, str],
        recusal_basis: Dict[str, List[str]],
        partial: List[str],
        windows: int,
        used: Dict[str, int],
        past_deadline: bool,
        near_deadline: bool,
        standby_recused: Dict[str, List[str]] | None = None,
        note: str | None = None,
    ) -> Dict[str, Any]:
        self_res = self._resources_of({**booking, "status": status})
        total_used = used["base"] + used["standby"] + self_res["base"] + self_res["standby"]
        out_reasons = list(reasons)
        if note:
            out_reasons.append(note)
        return {
            "status": status,
            "complete": bool(complete),
            "assigned": dict(assigned),
            "partial_seats": list(partial),
            "recusal_basis": dict(recusal_basis),
            "standby_recusal": dict(standby_recused or {}),
            "reasons": out_reasons,
            "windows": windows,
            "windows_used": total_used,
            "available_windows": max(0, windows - total_used),
            "self_resources": self_res,
            "past_deadline": past_deadline,
            "near_deadline": near_deadline,
            "deadline": booking.get("deadline"),
        }

    # --------------------------------------------------------- commit/events
    def _commit(
        self,
        booking: Dict[str, Any],
        result: Dict[str, Any],
        bookings: List[Dict[str, Any]] | None = None,
        *,
        emit_open: bool = False,
        previous: str | None = None,
    ) -> None:
        if previous is None:
            previous = booking.get("status")
        status = result["status"]
        emitted = dict(booking.get("emitted") or {})

        booking["status"] = status
        booking["assigned"] = result.get("assigned", {})
        booking["partial_seats"] = result.get("partial_seats", [])
        booking["reasons"] = result.get("reasons", [])
        booking["recusal_basis"] = result.get("recusal_basis", {})
        booking["standby_recusal"] = result.get("standby_recusal", {})
        booking["available_windows"] = result.get("available_windows")
        booking["updated_at"] = self._now()
        if status == STATUS_PROMOTED:
            booking["expect_case"] = True

        if bookings is None:
            bookings = self._load_bookings()
        replaced = False
        for i, existing in enumerate(bookings):
            if existing.get("booking_id") == booking["booking_id"]:
                bookings[i] = booking
                replaced = True
                break
        if not replaced:
            bookings.append(booking)

        event_map = {
            STATUS_ON_DUTY: "appeal_booking_on_duty",
            STATUS_PROMOTED: "appeal_booking_promoted",
            STATUS_EXTENDED: "appeal_booking_extended",
            STATUS_BLOCKED: "appeal_booking_blocked",
        }
        event = event_map.get(status)
        if emit_open:
            self.terminal.record_event(
                "appeal_case_opened",
                case_id=booking["case_id"], booking=booking["public_ref"],
                date=booking["date"], slot=booking["slot"], config=booking["config"],
                status=status,
                duty_digest=(booking.get("rosters") or {}).get("duty_digest"),
            )

        changed = status if status in event_map else None
        if changed and not emitted.get(changed):
            emitted[changed] = True
            self.terminal.record_event(
                event,
                case_id=booking["case_id"], booking=booking["public_ref"],
                date=booking["date"], slot=booking["slot"],
                assigned=booking.get("assigned"), recusal_basis=booking.get("recusal_basis"),
                standby_recusal=booking.get("standby_recusal"),
                reasons=booking.get("reasons"),
            )
        booking["emitted"] = emitted

        self._save_bookings(bookings)
        if status != previous:
            self._sync_case_status(booking["case_id"], status)

    def _sync_case_status(self, case_id: str, status: str) -> None:
        cases = self._load_cases()
        entry = cases["cases"].get(case_id)
        if entry is not None and entry.get("status") != status:
            entry["status"] = status
            self._save_cases(cases)

    # ------------------------------------------------------------- reviewer
    def set_reviewer_token(self, token: str) -> None:
        data = _load_json(self.auth_path, {"tokens": []})
        tokens = list({str(t) for t in data.get("tokens", []) if t})
        if token not in tokens:
            tokens.append(token)
        _atomic_write_json(self.auth_path, {"tokens": tokens})

    def _authorized(self, token: str | None) -> bool:
        data = _load_json(self.auth_path, {"tokens": []})
        tokens = {str(t) for t in data.get("tokens", []) if t}
        if not tokens:
            # No token configured: a supplied ownership token is accepted (and
            # audited); without one the view stays public.
            return token is not None
        return token is not None and token in tokens

    def reviewer_check(
        self,
        case_id: str,
        *,
        token: str | None = None,
        date: str | None = None,
    ) -> Dict[str, Any]:
        """Evaluate a booking; only an authorized reviewer sees staff detail."""
        booking = self._find_booking(case_id)
        if booking is None:
            raise AppealError(f"no booking for case {case_id!r}")
        result = self._evaluate(booking)
        self._commit(booking, result)
        authorized = self._authorized(token)
        self.terminal.record_event(
            "appeal_reviewer_access",
            case_id=case_id, booking=booking["public_ref"], authorized=authorized,
        )
        return self._reviewer_view(booking, result, authorized=authorized)

    check_booking = reviewer_check
    verify_booking = reviewer_check
    reviewer_verify = reviewer_check
    review = reviewer_check

    def _reviewer_view(
        self,
        booking: Mapping[str, Any],
        result: Mapping[str, Any],
        *,
        authorized: bool,
    ) -> Dict[str, Any]:
        schedule = self.schedule(booking["date"])
        people = self._people(booking["date"], booking["slot"], schedule) if authorized else {}
        original_case = booking.get("original_case_id") or booking["case_id"]

        def person_view(pid: str) -> Dict[str, Any]:
            person = people.get(pid)
            return {
                "person_id": pid,
                "name": self._person_name(person) if person else None,
                "locker_number": (person or {}).get("locker_number"),
                "credentials": sorted(person.get("_credentials", set())) if person else [],
            }

        assignees: Dict[str, Any] = {}
        if authorized:
            for role, pid in (result.get("assigned") or {}).items():
                assignees[role] = person_view(pid)

        recusal = []
        if authorized:
            for pid, basis in (result.get("recusal_basis") or {}).items():
                recusal.append({"person_id": pid, "basis": list(basis)})

        return {
            "case_id": booking["case_id"],
            "original_case_id": original_case,
            "booking_ref": booking["public_ref"],
            "date": booking["date"],
            "slot": booking["slot"],
            "strategy": booking["config"],
            "status": result["status"],
            "complete": bool(result["complete"]),
            "assigned": assignees if authorized else {},
            "partial_seats": result.get("partial_seats", []) if authorized else [],
            "recusal": recusal if authorized else [],
            "reasons": result.get("reasons", []) if authorized else [],
            "public_reason": self._public_reason(result.get("status")),
            "windows": result.get("windows"),
            "available_windows": result.get("available_windows"),
            "deadline": result.get("deadline"),
            "original_handler": None,  # public field is always blank
            "authorized": authorized,
            **({} if authorized else {"detail": "reviewer ownership check required"}),
        }

    @staticmethod
    def _public_reason(status: str | None) -> str:
        """Coarse, person-free explanation safe for the public/counter view."""
        return {
            STATUS_ON_DUTY: "both qualification seats covered by two independent reviewers",
            STATUS_PROMOTED: "seats covered after a legal substitution",
            STATUS_AWAITING: "waiting for an eligible substitute before the sign-in cut-off",
            STATUS_EXTENDED: "deferred: no eligible reviewer before the sign-in cut-off",
            STATUS_BLOCKED: "cannot be scheduled as requested",
            STATUS_CANCELLED: "cancelled",
        }.get(status, "open")

    # --------------------------------------------------------------- public
    def public_board(self, date: str | None = None) -> Dict[str, Any]:
        """Public number screen: named case ids and available windows only."""
        bookings = [b for b in self._load_bookings() if b.get("status") != STATUS_CANCELLED]
        if date is not None:
            bookings = [b for b in bookings if b.get("date") == date]
        cases = [
            {
                "case_id": b["case_id"],
                "date": b["date"],
                "slot": b["slot"],
                "booking_ref": b["public_ref"],
                "status": self._public_status(b.get("status")),
                "available_windows": self.available_windows(b["date"], b["slot"]),
                "original_handler": None,
            }
            for b in bookings
        ]
        schedules = self.schedules()
        dates = sorted({b["date"] for b in bookings} | (set(schedules) if date is None else set()))
        windows: List[Dict[str, Any]] = []
        for d in dates:
            schedule = schedules.get(d) or {}
            slot_source = schedule.get("slots") or sorted({b["slot"] for b in bookings if b["date"] == d})
            for slot in slot_source:
                windows.append({
                    "date": d,
                    "slot": _norm_slot(slot),
                    "available_windows": self.available_windows(d, _norm_slot(slot)),
                })
        return {"cases": cases, "windows": windows}

    public_screen = public_board
    public_listing = public_board
    number_screen = public_board
    board = public_board
    public_cases = public_board

    @staticmethod
    def _public_status(status: str | None) -> str:
        if status in (STATUS_ON_DUTY, STATUS_PROMOTED, STATUS_AWAITING):
            return "scheduled"
        if status == STATUS_EXTENDED:
            return "deferred"
        if status == STATUS_BLOCKED:
            return "unavailable"
        return "open"

    # ------------------------------------------------------------- recheck
    def recheck(self, *, date: str | None = None, token: str | None = None) -> Dict[str, Any]:
        """Re-verify already-issued bookings after a roster switch or a cancel."""
        targets = [b for b in self._load_bookings() if date is None or b.get("date") == date]
        authorized = self._authorized(token)
        results = []
        for booking in targets:
            result = self._evaluate(booking)
            self._commit(booking, result)
            results.append({
                "case_id": booking["case_id"],
                "booking_ref": booking["public_ref"],
                "date": booking["date"],
                "slot": booking["slot"],
                "status": result["status"],
                "complete": bool(result["complete"] and result["status"] != STATUS_CANCELLED),
                "available_windows": result.get("available_windows"),
                "assigned": (result.get("assigned") or {}) if authorized else {},
                "reasons": result.get("reasons", []),
            })
        self.terminal.record_event("appeal_bookings_rechecked", count=len(results), date=date)
        return {"bookings": results, "authorized": authorized}

    recheck_bookings = recheck

    # -------------------------------------------------------------- cancel
    def cancel_case(self, case_id: str, revocation: Mapping[str, Any] | None = None) -> Dict[str, Any]:
        """Cancel exactly one booking; other bookings keep their reservations."""
        booking = self._find_booking(case_id)
        if booking is None:
            raise AppealError(f"no booking for case {case_id!r}")
        if revocation is not None:
            try:
                payload = self.sealer.verify(dict(revocation))
            except ReceiptError as e:
                raise AppealError(f"booking revocation seal invalid: {e}") from e
            if payload.get("schema") != BOOKING_REVOCATION_SCHEMA:
                raise AppealError("not a booking revocation receipt")
            target = payload.get("booking_ref") or payload.get("booking_id")
            if target and target not in (booking["public_ref"], booking["booking_id"]):
                raise AppealError("revocation targets a different booking")

        booking["status"] = STATUS_CANCELLED
        booking["assigned"] = {}
        booking["partial_seats"] = []
        booking["recusal_basis"] = {}
        booking["reasons"] = ["booking cancelled"]
        booking["cancelled_at"] = self._now()
        bookings = self._load_bookings()
        for i, existing in enumerate(bookings):
            if existing.get("booking_id") == booking["booking_id"]:
                bookings[i] = booking
                break
        self._save_bookings(bookings)
        self._sync_case_status(case_id, STATUS_CANCELLED)
        self.terminal.record_event("appeal_case_cancelled", case_id=case_id, booking=booking["public_ref"])
        return {
            "case_id": case_id,
            "booking_ref": booking["public_ref"],
            "status": STATUS_CANCELLED,
            "remaining": [b["case_id"] for b in self._load_bookings() if b.get("status") != STATUS_CANCELLED],
        }

    cancel_booking = cancel_case
    cancel = cancel_case

    # -------------------------------------------------------------- queries
    def booking_status(self, case_id: str) -> Dict[str, Any]:
        booking = self._find_booking(case_id)
        if booking is None:
            raise AppealError(f"no booking for case {case_id!r}")
        return {
            "case_id": booking["case_id"],
            "booking_ref": booking["public_ref"],
            "date": booking["date"],
            "slot": booking["slot"],
            "strategy": booking["config"],
            "status": booking["status"],
            "available_windows": self.available_windows(booking["date"], booking["slot"]),
            "original_handler": None,
        }

    def bookings(self, date: str | None = None) -> List[Dict[str, Any]]:
        return [b for b in self._load_bookings() if date is None or b.get("date") == date]

    def get_booking(self, case_id: str) -> Dict[str, Any] | None:
        return self._find_booking(case_id)


# Friendly aliases so a desk can import whichever name reads best.
AppealDesk = AppealScheduler
AppealQueue = AppealScheduler
SchedulingDesk = AppealScheduler
AppealOffice = AppealScheduler


def new_location_schedule(
    sealer: TestSealer,
    *,
    date: str,
    schedule: Mapping[str, Any],
    issued_at: str,
) -> Dict[str, Any]:
    """Seal a location schedule for use with :meth:`AppealScheduler.register_schedule`."""
    payload = {
        "schema": LOCATION_SCHEMA,
        "date": date,
        "schedule": dict(schedule),
        "issued_at": issued_at,
    }
    payload.update({k: v for k, v in schedule.items() if k not in payload})
    return sealer.seal(payload)


def new_booking_revocation(
    sealer: TestSealer,
    *,
    booking_ref: str,
    reason: str,
    issued_at: str,
) -> Dict[str, Any]:
    """Seal a per-booking cancellation receipt (targets one booking only)."""
    payload = {
        "schema": BOOKING_REVOCATION_SCHEMA,
        "booking_ref": booking_ref,
        "reason": reason,
        "issued_at": issued_at,
    }
    return sealer.seal(payload)
