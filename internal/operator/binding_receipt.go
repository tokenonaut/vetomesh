package operator

import (
	"encoding/json"
	"errors"
	"os"
	"strings"

	"k8s.io/apimachinery/pkg/types"
)

const bindingReservationV2 = "binding-reservation-v2\n"

type bindingReceiptKind string

const (
	bindingObserved     bindingReceiptKind = "CONFIRMED"
	bindingAcknowledged bindingReceiptKind = "ACKNOWLEDGED"
)

type bindingReceipt struct {
	UID  types.UID          `json:"uid"`
	Kind bindingReceiptKind `json:"kind"`
}

// confirmReceipt pins the first durable confirmation. The exclusive file keeps
// concurrent readers from accepting another UID or rewriting its provenance.
func (s *bindingStateDir) confirmReceipt(key string, observed bindingReceipt, canPin bool) (bindingReceiptKind, error) {
	name := key + ".uid"
	if canPin {
		encoded, marshalErr := json.Marshal(observed)
		if marshalErr != nil {
			return "", marshalErr
		}
		// A leading newline distinguishes even a torn record from a legacy UID.
		if err := s.create(name, "\n"+string(encoded)); err == nil {
			return observed.Kind, nil
		} else if !errors.Is(err, os.ErrExist) {
			return "", err
		}
	}
	raw, err := s.readDurable(name)
	if err != nil {
		return "", err
	}
	var stored bindingReceipt
	if encoded, ok := strings.CutPrefix(raw, "\n"); ok {
		if decodeKubernetes([]byte(encoded), &stored) != nil {
			return "", ErrBindingWriteUnknown
		}
	} else {
		stored = bindingReceipt{UID: types.UID(raw), Kind: bindingAcknowledged}
	}
	if stored.UID != observed.UID || !validUID(stored.UID) || (stored.Kind != bindingObserved && stored.Kind != bindingAcknowledged) {
		return "", ErrBindingWriteUnknown
	}
	return stored.Kind, nil
}
