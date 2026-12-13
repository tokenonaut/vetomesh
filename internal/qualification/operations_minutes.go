package qualification

import (
	"bufio"
	"bytes"
	"errors"
	"slices"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
)

type pilotRoster struct {
	ProfileDigest    string        `json:"profileDigest"`
	Effect           domain.Effect `json:"effect"`
	StartUnixSeconds int64         `json:"startUnixSeconds"`
	Minutes          int64         `json:"minutes"`
	Members          []string      `json:"members"`
}

type pilotInterval struct {
	RosterDigest string `json:"rosterDigest"`
	Member       string `json:"member"`
	From         int64  `json:"fromMinute"`
	Until        int64  `json:"untilMinute"`
	State        string `json:"state"`
	ReportDigest string `json:"reportDigest"`
}

// Matches the original report from scripts/measure_pilot_minutes.py.
type pilotMinutes struct {
	RosterDigest    string        `json:"rosterDigest"`
	IntervalsDigest string        `json:"intervalsDigest"`
	Effect          domain.Effect `json:"effect"`
	StartUnix       int64         `json:"startUnixSeconds"`
	EndUnix         int64         `json:"endUnixSeconds"`
	ObservedUntil   int64         `json:"observedUntil"`
	Expected        int64         `json:"expectedTargetMinutes"`
	Current         int64         `json:"currentTargetMinutes"`
	Failed          int64         `json:"failedTargetMinutes"`
	Unknown         int64         `json:"unknownTargetMinutes"`
	Missing         int64         `json:"missingTargetMinutes"`
	ThresholdMet    bool          `json:"thresholdMet"`
}

func measureMinutes(plan operationPlan, effect domain.Effect, roster, intervals, report []byte) (pilotMinutes, error) {
	r, err := decodeExact[pilotRoster](roster)
	if err != nil || r.ProfileDigest != plan.ProfileDigest || r.Effect != effect || effect == domain.Observe ||
		r.StartUnixSeconds < 0 || r.StartUnixSeconds%60 != 0 || r.Minutes < 7*24*60 || r.Minutes > 366*24*60 ||
		len(r.Members) == 0 || len(r.Members) > 10_000 || len(intervals) > maxOperationsTrace {
		return pilotMinutes{}, errors.New("pilot roster requires the enrolled enforcement effect, membership and at least seven consecutive days")
	}
	start := time.Unix(r.StartUnixSeconds, 0).UTC()
	end := start.Add(time.Duration(r.Minutes) * time.Minute)
	supplied, err := decodeExact[pilotMinutes](report)
	observedUntil := time.Unix(supplied.ObservedUntil, 0).UTC()
	uncertainty := time.Duration(plan.ClockUncertaintyNS)
	if err != nil || !plan.contains(start) || !plan.contains(end) || observedUntil.Sub(end) < uncertainty ||
		!plan.contains(observedUntil) || plan.WindowEnd.Sub(observedUntil) < uncertainty {
		return pilotMinutes{}, errors.New("pilot report is malformed or lacks the original completed window")
	}
	byMember := make(map[string][]pilotInterval, len(r.Members))
	for _, member := range r.Members {
		if _, ok := byMember[member]; ok || !validDigest(member) {
			return pilotMinutes{}, errors.New("pilot roster contains a duplicate or invalid member identity")
		}
		byMember[member] = nil
	}
	lines := bufio.NewScanner(bytes.NewReader(intervals))
	lines.Buffer(make([]byte, 4096), 8192)
	for lines.Scan() {
		row, err := decodeExact[pilotInterval](lines.Bytes())
		member, exists := byMember[row.Member]
		if err != nil || !exists || row.RosterDigest != plan.RosterDigest || row.From < 0 || row.Until <= row.From || row.Until > r.Minutes ||
			!validDigest(row.ReportDigest) || (row.State != "CURRENT" && row.State != "FAILED" && row.State != "UNKNOWN") {
			return pilotMinutes{}, errors.New("invalid pilot interval or interval outside the fixed cohort")
		}
		byMember[row.Member] = append(member, row)
	}
	if err := lines.Err(); err != nil {
		return pilotMinutes{}, err
	}
	result := pilotMinutes{
		RosterDigest: plan.RosterDigest, IntervalsDigest: digest(intervals), Effect: r.Effect, StartUnix: start.Unix(),
		EndUnix: end.Unix(), ObservedUntil: supplied.ObservedUntil, Expected: int64(len(r.Members)) * r.Minutes,
	}
	for _, member := range byMember {
		// Equal endpoints must be adjacent even if different reports disagree.
		slices.SortFunc(member, func(a, b pilotInterval) int { return int(a.From - b.From) })
		var prior pilotInterval
		for _, row := range member {
			if row == prior {
				continue
			}
			if row.From < prior.Until {
				return pilotMinutes{}, errors.New("ambiguous overlapping pilot intervals for one member")
			}
			size := row.Until - row.From
			switch row.State {
			case "CURRENT":
				result.Current += size
			case "FAILED":
				result.Failed += size
			case "UNKNOWN":
				result.Unknown += size
			}
			prior = row
		}
	}
	result.Missing = result.Expected - result.Current - result.Failed - result.Unknown
	result.ThresholdMet = result.Current*1000 >= result.Expected*999
	if result != supplied {
		return pilotMinutes{}, errors.New("pilot report contradicts the original fixed roster and interval measurements")
	}
	return result, nil
}
