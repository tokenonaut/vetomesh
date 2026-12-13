package qualification

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

type GateDefinition struct {
	ID      string
	Phase   Phase
	Profile QualificationProfile
}

type GateCase struct {
	CaseID string `json:"caseId"`
	Status Status `json:"status"`
}

type GateResult struct {
	ID            string     `json:"gateId"`
	Phase         Phase      `json:"phase"`
	ProfileDigest string     `json:"profileDigest"`
	Status        Status     `json:"status"`
	Reason        string     `json:"reason,omitempty"`
	Cases         []GateCase `json:"cases"`
}

type Index struct {
	Version              string       `json:"version"`
	Scope                Scope        `json:"scope"`
	ProfileDigest        string       `json:"profileDigest"`
	BuildDigest          string       `json:"buildDigest"`
	PolicyDigest         string       `json:"policyDigest"`
	QAKeyID              string       `json:"qaKeyId"`
	Cases                []CaseResult `json:"cases"`
	Gates                []GateResult `json:"gates"`
	ActivationAuthorized bool         `json:"activationAuthorized"`
}

var gates = [...]string{"G0", "G1", "G2", "G3", "G4", "G5", "G6"}

func EvaluateGate(records []EvidenceRecord, gate GateDefinition) (GateResult, error) {
	p := gate.Profile
	rows, err := collect(p, records)
	if err != nil {
		return GateResult{}, err
	}
	if !validPhase(gate.Phase) {
		return GateResult{}, errors.New("unknown qualification phase")
	}
	result, err := evaluate(p, rows, gate.ID, gate.Phase)
	if err != nil {
		return GateResult{}, err
	}
	if err := p.checkCurrent(); err != nil {
		return GateResult{}, err
	}
	return result, nil
}

// SignIndex always derives every case and gate result from original inputs.
// It can sign an incomplete index without claiming a passing gate.
func SignIndex(p QualificationProfile, cases []TestCase, key ed25519.PrivateKey) ([]byte, error) {
	index, err := buildIndex(p, cases)
	if err != nil {
		return nil, err
	}
	return sign(indexMediaType, index, key, p.qa, MaxIndexBytes, p.checkCurrent)
}

// VerifyIndex checks the independent QA signature, then recomputes the signed
// index using externally enrolled scope and all original statement/report bytes.
func VerifyIndex(p QualificationProfile, cases []TestCase, signed []byte) (Index, error) {
	e, payload, err := openEnvelope(signed, indexMediaType, MaxIndexBytes)
	if err != nil {
		return Index{}, err
	}
	if err := authenticate(e, payload, p.qa); err != nil {
		return Index{}, err
	}
	index, err := buildIndex(p, cases)
	if err != nil {
		return Index{}, err
	}
	actual, err := json.Marshal(index)
	if err != nil || !bytes.Equal(actual, payload) {
		return Index{}, errors.New("signed index differs from independently evaluated case evidence, enrollment or scope")
	}
	if err := p.checkCurrent(); err != nil {
		return Index{}, err
	}
	return index, nil
}

type slot struct {
	id    string
	phase Phase
}

func buildIndex(p QualificationProfile, inputs []TestCase) (Index, error) {
	if len(inputs) > len(cases)*len(phases) {
		return Index{}, errors.New("too many qualification case statements")
	}
	records := make([]EvidenceRecord, 0, len(inputs))
	for _, input := range inputs {
		record, err := RunCase(input, p)
		if err != nil {
			return Index{}, err
		}
		records = append(records, record)
	}
	rows, err := collect(p, records)
	if err != nil {
		return Index{}, err
	}
	out := Index{
		Version: Version, Scope: copyScope(p.scope), ProfileDigest: p.digest, BuildDigest: p.buildDigest,
		PolicyDigest: p.policyDigest, QAKeyID: p.qa.id,
	}
	for _, phase := range phases {
		for _, c := range cases {
			out.Cases = append(out.Cases, rowFor(rows, c.id, phase))
		}
		for _, gate := range gates {
			result, err := evaluate(p, rows, gate, phase)
			if err != nil {
				return Index{}, err
			}
			out.Gates = append(out.Gates, result)
		}
	}
	return out, nil
}

func collect(p QualificationProfile, records []EvidenceRecord) (map[slot]CaseResult, error) {
	if p.digest == "" || len(records) > len(cases)*len(phases) {
		return nil, errors.New("an enrolled profile and bounded evidence are required")
	}
	now, err := p.current()
	if err != nil {
		return nil, err
	}
	out := make(map[slot]CaseResult, len(records))
	supplements := make(map[slot]string)
	for _, record := range records {
		r := record.Result()
		if record.profileDigest != p.digest || record.policyDigest != p.policyDigest ||
			r.ObservedAt == nil || r.ObservedAt.After(now) {
			return nil, errors.New("case record belongs to a different enrollment, time or qualification profile")
		}
		key := slot{r.CaseID, r.Phase}
		if _, ok := out[key]; ok {
			return nil, fmt.Errorf("duplicate case result for %s in %s", r.CaseID, r.Phase)
		}
		if strings.HasPrefix(r.CaseID, "G5-") || strings.HasPrefix(r.CaseID, "G6-") {
			proof := slot{r.ReportDigest, r.Phase}
			if other := supplements[proof]; other != "" {
				return nil, fmt.Errorf("%s and %s require distinct supplemental evidence", other, r.CaseID)
			}
			supplements[proof] = r.CaseID
		}
		out[key] = r
	}
	return out, nil
}

func rowFor(rows map[slot]CaseResult, id string, phase Phase) CaseResult {
	if r, ok := rows[slot{id, phase}]; ok {
		return r
	}
	return CaseResult{CaseID: id, Phase: phase, Status: NotRun, Reason: "no enrolled case record supplied"}
}

func validPhase(p Phase) bool { return p == Implementation || p == Integration || p == Qualification }

func evaluate(p QualificationProfile, rows map[slot]CaseResult, id string, phase Phase) (GateResult, error) {
	required, inapplicable := gateCases(p.scope, id)
	if required == nil {
		return GateResult{}, errors.New("unknown qualification gate")
	}
	result := GateResult{ID: id, Phase: phase, ProfileDigest: p.digest, Status: Pass, Cases: make([]GateCase, 0, len(required))}
	for _, c := range required {
		row := rowFor(rows, c, phase)
		result.Cases = append(result.Cases, GateCase{c, row.Status})
		switch row.Status {
		case Fail:
			result.Status = Fail
		case Blocked:
			if result.Status != Fail {
				result.Status = Blocked
			}
		case NotRun:
			if result.Status == Pass {
				result.Status = NotRun
			}
		case Excluded:
			if id != "G5" && id != "G6" && result.Status != Fail {
				result.Status = Blocked
			}
		}
	}
	if inapplicable != "" {
		result.Status, result.Reason = NotApplicable, inapplicable
	}
	return result, nil
}

func gateCases(scope Scope, id string) ([]string, string) {
	switch id {
	case "G0":
		return []string{"G0-CONTRACTS"}, ""
	case "G1":
		required := []string{"P0-01", "P0-02", "P0-03", "P0-04", "P0-05", "P0-06", "P0-07", "P0-14", "P0-15", "P0-16", "RUNTIME-CONTROLS"}
		if !scope.denial() {
			return required, "the profile makes no denial claim"
		}
		return required, ""
	case "G2":
		return []string{"P0-08", "P0-09", "P0-10", "P0-11", "P0-12", "P0-19", "P0-20"}, ""
	case "G3":
		return []string{"P0-17", "P0-18", "G3-DURABILITY"}, ""
	case "G4":
		if scope.NetworkAdapter == "" {
			return []string{"P0-13"}, "the profile claims no network response adapter"
		}
		return []string{"P0-13", "RUNTIME-CONTROLS"}, ""
	case "G5":
		return append(coreCases(), "G5-BENCHMARK", "G5-OFFLINE-DRAIN", "G5-OPERATIONS", "G5-CANARY"), ""
	case "G6":
		required := append(coreCases(), "G6-BASELINE")
		if scope.Expansion == nil {
			return required, "the profile claims no expansion from a prior build"
		}
		return required, ""
	default:
		return nil, ""
	}
}

func coreCases() []string {
	out := make([]string, 0, len(cases))
	for _, c := range cases {
		if strings.HasPrefix(c.id, "P0-") || c.id == "G0-CONTRACTS" || c.id == "G3-DURABILITY" || c.id == "RUNTIME-CONTROLS" {
			out = append(out, c.id)
		}
	}
	return out
}
