// Package exporters maps and delivers versioned telemetry records.
package exporters

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"github.com/tokenonaut/vetomesh/pkg/plugin"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const OTLPLogsProfile = "otlp-logs-v1"

type textValue struct {
	Text string `json:"stringValue"`
}
type attribute struct {
	Key   string    `json:"key"`
	Value textValue `json:"value"`
}
type record struct {
	ObservedTimeUnixNano string `json:"observedTimeUnixNano,omitempty"`
	Body                 struct {
		Native []byte `json:"bytesValue"`
	} `json:"body"`
	Attributes []attribute `json:"attributes"`
}

func (r *record) add(key, value string) {
	r.Attributes = append(r.Attributes, attribute{"vetomesh." + key, textValue{value}})
}

// Index singular native fields, using descriptor order for stable bytes.
// Repeated records remain whole in the body and have a searchable count.
func (r *record) index(m protoreflect.Message, prefix string) error {
	fields := m.Descriptor().Fields()
	for i := 0; i < fields.Len(); i++ {
		f := fields.Get(i)
		key := prefix + string(f.Name())
		if f.IsList() {
			r.add(key+".count", strconv.Itoa(m.Get(f).List().Len()))
			continue
		}
		if !m.Has(f) {
			continue
		}
		v := m.Get(f)
		switch f.Kind() {
		case protoreflect.MessageKind:
			if err := r.index(v.Message(), key+"."); err != nil {
				return err
			}
		case protoreflect.StringKind:
			r.add(key, v.String())
		case protoreflect.Uint32Kind, protoreflect.Uint64Kind:
			r.add(key, strconv.FormatUint(v.Uint(), 10))
		case protoreflect.EnumKind:
			r.add(key, string(f.Enum().Values().ByNumber(v.Enum()).Name()))
		default:
			return errors.New("unmapped native field type")
		}
	}
	return nil
}

// MapOTLPLogs returns one OTLP JSON ExportLogsServiceRequest. The body carries
// the original encoded bytes. The mapping attests neither identity nor delivery.
func MapOTLPLogs(source []byte, encoding string) ([]byte, error) {
	event, err := decodeNative(source, encoding)
	if err != nil {
		return nil, err
	}

	var r record
	r.Body.Native = source
	digest := sha256.Sum256(source)
	r.add("source.sha256", "sha256:"+hex.EncodeToString(digest[:]))
	r.add("source.encoding", encoding)
	if err := r.index(event.ProtoReflect(), ""); err != nil {
		return nil, err
	}
	return marshalOTLPLog(r, OTLPLogsProfile)
}

func decodeNative(source []byte, encoding string) (*pb.NativeEnvelope, error) {
	var event pb.NativeEnvelope
	switch encoding {
	case "json":
		return &event, plugin.UnmarshalJSON(source, &event)
	case "protobuf":
		return &event, plugin.UnmarshalBinary(source, &event)
	default:
		return nil, errors.New("unsupported native encoding")
	}
}

func marshalOTLPLog(r record, profile string) ([]byte, error) {
	scopeLogs := map[string]any{
		"scope":      map[string]string{"name": "vetomesh.exporter", "version": profile},
		"logRecords": []record{r},
	}
	resource := map[string]any{"scopeLogs": []any{scopeLogs}}
	return json.Marshal(map[string]any{"resourceLogs": []any{resource}})
}
