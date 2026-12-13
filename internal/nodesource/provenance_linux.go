package nodesource

import (
	"context"
	"crypto/sha256"
	"time"
)

// RecordOrigin identifies the exact upstream file incarnation and framed
// byte range. The last byte of the range is the LF record separator.
type RecordOrigin struct {
	Inode, Device uint64
	BirthSecond   int64
	BirthNano     uint32
	Start, End    int64
	NativeSHA256  [32]byte
}

// PolicyWitness associates those bytes with the one exact source-side
// incarnation responsible for their generation during a continuous interval.
// The provider must establish continuity through any source buffering before
// publishing a witness. Observing the policy when reading the file is weaker.
type PolicyWitness struct {
	Origin                       RecordOrigin
	BootID, PolicyUID, Namespace string
	From, Through                time.Time
}

// Evidence joins the live vm37 identity with historical source provenance.
// ProveOrigin belongs to an independently authenticated source-side reader.
// Configuration, exporter fields and current policy inspection alone cannot
// supply it. A zero witness means the origin could not be established.
type Evidence struct {
	VerifyCurrent func(context.Context) error
	ProveOrigin   func(context.Context, RecordOrigin) (PolicyWitness, error)
}

func origin(file fileID, start, end int64, raw []byte) RecordOrigin {
	return RecordOrigin{file.Inode, file.Device, file.BirthSecond, file.BirthNano,
		start, end, sha256.Sum256(raw)}
}

func (w PolicyWitness) matches(cfg Config, expected RecordOrigin, observed, now time.Time) bool {
	return w.Origin == expected && w.BootID == cfg.Enrollment.BootID && w.PolicyUID == cfg.PolicyUID &&
		w.Namespace == "vm37" && !w.From.Before(cfg.NotBefore) && !w.Through.After(now) &&
		!observed.Before(w.From) && !observed.After(w.Through)
}
