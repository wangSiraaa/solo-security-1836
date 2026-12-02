"""Appeal-intake scheduling tests.

These exercise the scenarios in the task brief:

* mounted roster 白 + 周, both present and not former handlers -> a case may
  genuinely take a window;
* switching the live roster to a new generation where 周 is not staffed in the
  slot -> 白 cannot fill both seats;
* switching back, but another on-site case already occupies 周 in the slot ->
  even though she is on the roster she can only take one seat;
* an operator cancels one case, then already-issued bookings are re-checked and
  the original mounted query still works;
* ``hold`` vs ``release`` reservation strategies, standby promotion, deferral
  receipts, public-screen blindness, reviewer gating.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from duty_tape.appeal import AppealError, AppealScheduler
from duty_tape.protocol import (
    artifact_records,
    build_artifact,
    dependency_pin,
    seal_artifact,
)
from duty_tape.query import QueryEndpoint
from duty_tape.receiver import RecoveryTerminal
from duty_tape.sealer import TestSealer, new_revocation

SEALER = TestSealer()
DATE = "2026-11-27"

# Two credentialed staff in the pm slot: 白 (Bai) and 周 (Zhou).  A third hand,
# 李 (Li), is a standby verify-capable reviewer.
CONTACTS = """person_id,name,abbr
p2,Bai,BAI
p4,Zhou,ZH
p5,Li,LI
"""

LOCKERS = """locker_id,locker_number
L1,A-101
L2,B-207
"""

DUTY_PM = """date,shift,person_id,locker_id,credentials,signed_in,handled_cases
2026-11-27,pm,p2,L1,read|verify,yes,
2026-11-27,pm,p4,L2,read|verify,yes,
2026-11-27,night,p5,L2,read|verify,yes,
"""

# New live generation: 周 is not assigned any pm cabinet post this slot.
DUTY_PM_NO_ZHOU = """date,shift,person_id,locker_id,credentials,signed_in,handled_cases
2026-11-27,pm,p2,L1,read|verify,yes,
"""

# 周 present but is a former handler of original case A1 -> must recuse.
DUTY_PM_ZHOU_HANDLED = """date,shift,person_id,locker_id,credentials,signed_in,handled_cases
2026-11-27,pm,p2,L1,read|verify,yes,
2026-11-27,pm,p4,L2,read|verify,yes,A1
"""


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name) / "terminal"
        self.clock = "2026-11-27T08:00:00+00:00"
        self.sealer = SEALER

    def tearDown(self) -> None:
        self._td.cleanup()

    def terminal(self, clock: str | None = None) -> RecoveryTerminal:
        return RecoveryTerminal(
            self.root,
            sealer=self.sealer,
            clock=lambda: (clock or self.clock),
        )

    def build(self, gen: int, duty_body: str, *, batch: str = "B-APPEAL", lockers_body: str = LOCKERS):
        contacts = build_artifact(
            batch=batch, kind="contacts", generation=gen, body=CONTACTS,
            issued_at="2026-11-27T08:00:00+00:00",
        )
        lockers = build_artifact(
            batch=batch, kind="lockers", generation=gen, body=lockers_body,
            issued_at="2026-11-27T08:00:00+00:00",
        )
        duty = build_artifact(
            batch=batch, kind="duty", generation=gen, body=duty_body,
            issued_at="2026-11-27T08:00:00+00:00",
            dependencies=[dependency_pin(lockers)],
        )
        for art in (contacts, lockers, duty):
            seal_artifact(art, self.sealer)
        return contacts, lockers, duty

    def feed(self, artifacts, clock: str | None = None):
        for art in artifacts:
            blob = "".join(
                json.dumps(r, sort_keys=True) + "\n" for r in artifact_records(art)
            ).encode()
            res = self.terminal(clock).feed_bytes(blob)
            self.assertFalse(res["rejected"], res["rejected"])
        return artifacts

    def scheduler(self, *, clock: str | None = None, token: str | None = None) -> AppealScheduler:
        term = self.terminal(clock)
        return AppealScheduler(
            self.root,
            terminal=term,
            sealer=self.sealer,
            clock=lambda: (clock or self.clock),
            reviewer_token=token,
        )

    def register(self, sched: AppealScheduler, **kw):
        schedule = {
            "date": DATE,
            "slots": ["pm"],
            "default_slot": "pm",
            "windows": kw.pop("windows", 1),
            "signin_deadline": kw.pop("signin_deadline", "2026-11-27T09:00:00+00:00"),
            "near_deadline_minutes": kw.pop("near_deadline_minutes", 15),
        }
        schedule.update(kw)
        return sched.register_schedule(schedule, date=DATE)


class MountedRosterTests(Base):
    def test_both_present_and_unconflicted_case_takes_window(self):
        self.feed(self.build(1, DUTY_PM))
        sched = self.scheduler()
        self.register(sched, windows=2)

        booking = sched.open_case(
            "A1", date=DATE, base={"read": "p2", "verify": "p4"},
        )
        self.assertEqual(booking["status"], "on_duty")
        self.assertTrue(booking["complete"])

        # A genuinely held window: total available drops from 2 to 1.
        self.assertEqual(sched.available_windows(DATE, "pm"), 1)

        # Reviewer, after ownership check, can resolve two distinct people with
        # each required credential covered.
        review = sched.reviewer_check("A1", token="OWNER")
        self.assertTrue(review["authorized"])
        roles = {k: v["person_id"] for k, v in review["assigned"].items()}
        self.assertEqual(roles["read"], "p2")
        self.assertEqual(roles["verify"], "p4")
        self.assertEqual(len(set(roles.values())), 2)

    def test_single_person_cannot_fill_both_seats(self):
        self.feed(self.build(1, DUTY_PM))
        sched = self.scheduler()
        self.register(sched, windows=2)
        booking = sched.open_case("A2", date=DATE, base={"read": "p2", "verify": "p2"})
        self.assertEqual(booking["status"], "blocked")
        self.assertFalse(booking["complete"])

    def test_new_roster_without_zhou_blocks_second_seat(self):
        self.feed(self.build(1, DUTY_PM))
        sched = self.scheduler()
        self.register(sched, windows=2)
        booking = sched.open_case("A3", date=DATE, base={"read": "p2", "verify": "p4"})
        self.assertTrue(booking["complete"])

        # Actually switch the live roster to a new generation; 周 loses the pm
        # post, so the verify seat cannot be silently filled by 白 too.
        self.feed(self.build(2, DUTY_PM_NO_ZHOU), clock="2026-11-27T08:30:00+00:00")
        res = sched.recheck(date=DATE)  # re-verify already-issued bookings
        entry = next(b for b in res["bookings"] if b["case_id"] == "A3")
        self.assertFalse(entry["complete"])
        self.assertNotEqual(entry["status"], "on_duty")
        # No single person took both seats.
        none_both = all(
            v.get("person_id") != "p2" for k, v in entry.get("assigned", {}).items() if k == "verify"
        ) or entry.get("assigned", {}) == {}
        self.assertTrue(none_both)

    def test_zhou_occupied_elsewhere_only_takes_one_seat(self):
        self.feed(self.build(1, DUTY_PM))
        sched = self.scheduler()
        self.register(sched, windows=3)

        # Another on-site case already occupies 周 in this slot.
        first = sched.open_case("X", date=DATE, base={"read": "p2", "verify": "p4"})
        self.assertTrue(first["complete"])

        second = sched.open_case("Y", date=DATE, base={"read": "p2", "verify": "p4"})
        # 周 is on the roster, but already committed elsewhere in the slot:
        # she may fill at most one seat, so Y cannot complete.
        self.assertFalse(second["complete"])
        attached = {v for v in (second.get("assigned") or {}).values()}
        self.assertNotIn("p4", attached)


class CancelAndRecheckTests(Base):
    def test_operator_cancels_one_case_then_recheck(self):
        self.feed(self.build(1, DUTY_PM))
        sched = self.scheduler()
        self.register(sched, windows=3)
        a = sched.open_case("A1", date=DATE, base={"read": "p2", "verify": "p4"})
        b = sched.open_case("B1", date=DATE, base={"read": "p2", "verify": "p4"})
        # B1 cannot complete while A1 holds both people.
        self.assertFalse(b["complete"])

        cancelled = sched.cancel_case("A1")
        self.assertEqual(cancelled["status"], "cancelled")
        self.assertIn("B1", cancelled["remaining"])

        res = sched.recheck(date=DATE)
        b_entry = next(x for x in res["bookings"] if x["case_id"] == "B1")
        # The original booking still exists; with A1 gone the people are free.
        self.assertEqual(sched.available_windows(DATE, "pm"), 2)

        # The original mounted query remains usable.
        q = QueryEndpoint(self.root)
        self.assertEqual(q.person("Zhou", DATE)["locker_number"], "B-207")
        self.assertTrue(q.duty_roster(DATE))

        # Bookings are never removed by cancellation.
        self.assertEqual({x["case_id"] for x in sched.bookings()}, {"A1", "B1"})


class StrategyTests(Base):
    def test_hold_standby_consumes_window_release_does_not(self):
        self.feed(self.build(1, DUTY_PM))
        sched = self.scheduler()
        self.register(sched, windows=2)

        # hold: reserve a standby -> same-slot capacity drops.
        hold = sched.open_case(
            "H1", date=DATE, base={"read": "p2", "verify": "p4"},
            standby=["p5"], strategy="hold",
        )
        self.assertTrue(hold["complete"])
        self.assertEqual(sched.available_windows(DATE, "pm"), 0)  # 1 base + 1 standby

        # A fresh terminal/scheduler with release keeps more capacity.
        sched2 = self.scheduler()
        self.register(sched2, windows=2)  # does not touch bookings (same store)
        # Cancel H1 to isolate release accounting.
        sched2.cancel_case("H1")
        rel = sched2.open_case(
            "R1", date=DATE, base={"read": "p2", "verify": "p4"},
            standby=["p5"], strategy="release",
        )
        self.assertTrue(rel["complete"])
        self.assertEqual(sched2.available_windows(DATE, "pm"), 1)  # base only

    def test_hold_promotes_legal_standby_when_main_absent(self):
        self.feed(self.build(1, DUTY_PM))
        sched = self.scheduler()
        self.register(sched, windows=2)
        booking = sched.open_case(
            "P1", date=DATE, base={"read": "p2", "verify": "p4"},
            standby=["p5"], strategy="hold", absent=["p4"],
        )
        self.assertEqual(booking["status"], "promoted")
        self.assertTrue(booking["complete"])
        review = sched.reviewer_check("P1", token="OWNER")
        # 白 reads, 李 verifies: two distinct, independent people.
        self.assertEqual(review["assigned"]["read"]["person_id"], "p2")
        self.assertEqual(review["assigned"]["verify"]["person_id"], "p5")

    def test_release_defers_at_cutoff_when_candidates_taken(self):
        self.feed(self.build(1, DUTY_PM))
        # At the cut-off (after deadline), release has no eligible spare.
        sched = self.scheduler(clock="2026-11-27T09:30:00+00:00")
        self.register(sched, windows=1, signin_deadline="2026-11-27T09:00:00+00:00")
        booking = sched.open_case(
            "D1", date=DATE, base={"read": "p2", "verify": "p4"},
            strategy="release", absent=["p4"],
        )
        self.assertEqual(booking["status"], "extended")
        self.assertFalse(booking["complete"])
        # A deferral receipt was left in the tamper-evident ledger.
        events = self.terminal().history({"appeal_booking_extended"})
        self.assertTrue(events)
        self.assertEqual(events[-1]["case_id"], "D1")

    def test_release_waits_before_cutoff(self):
        self.feed(self.build(1, DUTY_PM))
        sched = self.scheduler(clock="2026-11-27T08:30:00+00:00")
        self.register(sched, windows=1, signin_deadline="2026-11-27T09:00:00+00:00")
        booking = sched.open_case(
            "W1", date=DATE, base={"read": "p2", "verify": "p4"},
            strategy="release", absent=["p4"],
        )
        self.assertEqual(booking["status"], "awaiting")


class RecusalTests(Base):
    def test_former_handler_recuses_and_reviewer_sees_basis(self):
        self.feed(self.build(1, DUTY_PM_ZHOU_HANDLED))
        sched = self.scheduler()
        self.register(sched, windows=2, original_cases={"A1": ["p4"]})
        booking = sched.open_case("A1", date=DATE, base={"read": "p2", "verify": "p4"})
        self.assertFalse(booking["complete"])
        # Public surface never names the recused person.
        self.assertIsNone(booking["original_handler"])
        self.assertEqual(booking["recusal"], [])
        # Reviewer with ownership token can see the exact recusal basis.
        review = sched.reviewer_check("A1", token="OWNER")
        reasons = " ".join(
            b for item in review["recusal"] for b in item["basis"]
        )
        self.assertIn("p4", reasons)
        self.assertIn("A1", reasons)

    def test_public_board_blind_but_reviewer_gated(self):
        self.feed(self.build(1, DUTY_PM))
        sched = self.scheduler(token="OWNER")
        self.register(sched, windows=2)
        sched.open_case("A1", date=DATE, base={"read": "p2", "verify": "p4"})

        board = sched.public_board(DATE)
        self.assertIn("A1", {c["case_id"] for c in board["cases"]})
        for case in board["cases"]:
            self.assertIsNone(case["original_handler"])
        # No staff identities leak to the public screen.
        blob = json.dumps(board, ensure_ascii=False)
        self.assertNotIn("p2", blob)
        self.assertNotIn("p4", blob)

        unauthorized = sched.reviewer_check("A1", token=None)
        self.assertFalse(unauthorized["authorized"])
        self.assertEqual(unauthorized["assigned"], {})
        authorized = sched.reviewer_check("A1", token="OWNER")
        self.assertTrue(authorized["authorized"])
        self.assertTrue(authorized["assigned"])


class IntakeGuardsTests(Base):
    def test_full_slot_rejects_new_number(self):
        self.feed(self.build(1, DUTY_PM))
        sched = self.scheduler()
        self.register(sched, windows=1)
        sched.open_case("A1", date=DATE, base={"read": "p2", "verify": "p4"})
        self.assertEqual(sched.available_windows(DATE, "pm"), 0)
        with self.assertRaises(AppealError):
            sched.open_case("A2", date=DATE, base={"read": "p2", "verify": "p4"})

    def test_double_booking_same_person_same_slot_rejected(self):
        self.feed(self.build(1, DUTY_PM))
        sched = self.scheduler()
        self.register(sched, windows=3)
        sched.open_case("A1", date=DATE, base={"read": "p2", "verify": "p4"})
        b = sched.open_case("A2", date=DATE, base={"read": "p2", "verify": "p5"})
        # p2 is already committed in this slot, so A2 cannot complete using p2.
        self.assertFalse(b["complete"])


class StagingAndPaperTests(Base):
    def test_staged_fragment_and_paper_roster_cannot_stand_in(self):
        # Live roster has only 白 in pm; no verified 周.
        self.feed(self.build(1, DUTY_PM_NO_ZHOU))
        sched = self.scheduler()
        self.register(sched, windows=2)

        # A "paper" roster or staging fragment claiming 周 is present is not
        # mounted and must never be used to fill the verify seat.
        booking = sched.open_case("S1", date=DATE, base={"read": "p2", "verify": "p4"})
        self.assertFalse(booking["complete"])
        # The verify seat is not silently filled by 白 alone (no dual seat).
        self.assertNotIn("verify", booking.get("assigned") or {})

        # Reviewer sees 周 is simply not on the live table.
        review = sched.reviewer_check("S1", token="OWNER")
        self.assertFalse(review["complete"])

    def test_standby_must_be_verified_enabled_person(self):
        self.feed(self.build(1, DUTY_PM))
        sched = self.scheduler()
        self.register(sched, windows=2)
        booking = sched.open_case(
            "T1", date=DATE, base={"read": "p2", "verify": "p4"},
            standby=["ghost"], strategy="hold", absent=["p4"],
        )
        # A fabricated standby is not promoted.
        self.assertNotEqual(booking["status"], "promoted")
        self.assertFalse(booking["complete"])


class CancelIndependenceTests(Base):
    def test_cancel_one_keeps_other_reservations(self):
        self.feed(self.build(1, DUTY_PM))
        sched = self.scheduler()
        self.register(sched, windows=2)
        # Two cases on disjoint staff windows.
        sched.open_case("U1", date=DATE, base={"read": "p2", "verify": "p4"}, strategy="hold")
        sched.open_case("U2", date=DATE, base={"read": "p5", "verify": "p5"})  # blocked (same person)
        # U2 cannot complete because one person filled both seats.
        self.assertEqual(sched.get_booking("U2")["status"], "blocked")

        sched.cancel_case("U1")
        # 乙案(U2) is not silently revived nor reassigned.
        self.assertEqual(sched.get_booking("U2")["status"], "blocked")
        self.assertEqual(sched.available_windows(DATE, "pm"), 2)

    def test_cancel_with_sealed_receipt_targets_one_booking(self):
        self.feed(self.build(1, DUTY_PM))
        sched = self.scheduler()
        self.register(sched, windows=2)
        sched.open_case("V1", date=DATE, base={"read": "p2", "verify": "p4"})
        sched.open_case("V2", date=DATE, base={"read": "p5", "verify": "p5"})

        ref = sched.get_booking("V1")["public_ref"]
        from duty_tape.appeal import new_booking_revocation
        rev = new_booking_revocation(
            self.sealer, booking_ref=ref, reason="operator cancel",
            issued_at="2026-11-27T08:10:00+00:00",
        )
        sched.cancel_case("V1", rev)
        # A revocation aimed at V1 cannot cancel V2.
        self.assertEqual(sched.get_booking("V2")["status"], "blocked")
        with self.assertRaises(AppealError):
            sched.cancel_case("V2", rev)


if __name__ == "__main__":
    unittest.main()
