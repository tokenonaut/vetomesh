import json
import unittest

from scripts.measure_pilot_minutes import WEEK, digest, measure


class PilotMinutesTest(unittest.TestCase):
    a = digest(b"synthetic member a")
    b = digest(b"synthetic member b")
    profile = digest(b"synthetic profile")
    end = WEEK * 60

    def roster(self, **overrides):
        config = dict(profileDigest=self.profile, effect="DENY_OPERATION", members=[self.a, self.b],
                      startUnixSeconds=0, minutes=WEEK)
        config.update(overrides)
        return json.dumps(config).encode()

    def row(self, member, lo, hi, state="CURRENT", **overrides):
        row = dict(rosterDigest=digest(self.roster()), member=member, fromMinute=lo, untilMinute=hi,
                   state=state, reportDigest=digest(b"independent interval report"))
        row.update(overrides)
        return (json.dumps(row) + "\n").encode()

    def test_denominator_and_threshold(self):
        known = self.row(self.a, 0, WEEK)
        for missing, meets in ((20, True), (21, False)):
            with self.subTest(missing=missing):
                result = measure(self.roster(), [self.row(self.b, missing, WEEK), known, known], self.end)
                self.assertEqual(result["expectedTargetMinutes"], WEEK * 2)
                self.assertEqual(result["currentTargetMinutes"], WEEK * 2 - missing)
                self.assertEqual(result["missingTargetMinutes"], missing)
                self.assertIs(result["thresholdMet"], meets)

    def test_source_disappears_or_reports_failure(self):
        rows = [self.row(self.a, 2, 7, "FAILED"), self.row(self.a, 7, 9, "UNKNOWN")]
        result = measure(self.roster(), rows, self.end)
        self.assertEqual(result["failedTargetMinutes"], 5)
        self.assertEqual(result["unknownTargetMinutes"], 2)
        self.assertEqual(result["missingTargetMinutes"], WEEK * 2 - 7)
        self.assertFalse(result["thresholdMet"])

    def test_ambiguous_evidence_is_invalid(self):
        for row in (self.row(self.a, 1, 3), self.row(self.a, 0, 2, "FAILED"),
                    self.row(self.a, 0, 2, reportDigest=self.profile), self.row(self.profile, 0, 1),
                    self.row(self.a, 2, 3, rosterDigest=self.profile)):
            with self.subTest(row=row), self.assertRaises(ValueError):
                measure(self.roster(), [self.row(self.a, 0, 2), row], self.end)

    def test_short_or_wrong_scope(self):
        for roster, cutoff in ((self.roster(), self.end - 1), (self.roster(minutes=WEEK-1), self.end),
                               (self.roster(effect="OBSERVE"), self.end), (self.roster(members=[self.a]*2), self.end)):
            with self.subTest(roster=roster, cutoff=cutoff), self.assertRaises(ValueError):
                measure(roster, [], cutoff)
