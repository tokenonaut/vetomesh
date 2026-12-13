package collector

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const maxRetryStep = 6

type deliveryResult struct {
	status, digest, tenant string
	attempts               uint8
	nextAttempt            time.Time
}

func deliveryResultChecksum(key, id string, body []byte) [sha256.Size]byte {
	return sha256.Sum256(append([]byte(key+"\n"+id+"\n"), body...))
}

func (r deliveryResult) encode(key, id string) []byte {
	body := fmt.Appendf(nil, "%s %s", r.status, r.digest)
	switch r.status {
	case "excluded":
		body = fmt.Appendf(body, " %s", r.tenant)
	case "retry":
		body = fmt.Appendf(body, " %s %d %d", r.tenant, r.attempts, r.nextAttempt.UnixMilli())
	}
	body = append(body, '\n')
	sum := deliveryResultChecksum(key, id, body)
	return append(body, sum[:]...)
}

func parseDeliveryResult(key, id string, data []byte) (deliveryResult, bool) {
	var r deliveryResult
	if len(data) <= sha256.Size {
		return r, false
	}
	body := data[:len(data)-sha256.Size]
	sum := deliveryResultChecksum(key, id, body)
	line, ok := strings.CutSuffix(string(body), "\n")
	if !ok || !bytes.Equal(sum[:], data[len(body):]) {
		return r, false
	}
	fields := strings.Split(line, " ")
	if len(fields) < 2 || len(fields[1]) != sha256.Size*2 {
		return r, false
	}
	digest, err := hex.DecodeString(fields[1])
	if err != nil || hex.EncodeToString(digest) != fields[1] {
		return r, false
	}
	r.status, r.digest = fields[0], fields[1]
	switch r.status {
	case "accepted", "unconfirmed":
		return r, len(fields) == 2
	case "excluded":
		if len(fields) != 3 || !part.MatchString(fields[2]) {
			return r, false
		}
		r.tenant = fields[2]
		return r, true
	case "retry":
		if len(fields) != 5 || !part.MatchString(fields[2]) {
			return r, false
		}
		attempt, attemptErr := strconv.ParseUint(fields[3], 10, 8)
		when, timeErr := strconv.ParseInt(fields[4], 10, 64)
		if attemptErr != nil || attempt == 0 || attempt > maxRetryStep || timeErr != nil || when <= 0 {
			return r, false
		}
		r.tenant, r.attempts, r.nextAttempt = fields[2], uint8(attempt), time.UnixMilli(when)
		return r, true
	default:
		return r, false
	}
}
