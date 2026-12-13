package plugin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strconv"

	pb "github.com/tokenonaut/vetomesh/api/gen/vetomesh/v1alpha1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func MarshalJSON(message proto.Message) ([]byte, error) {
	if err := ValidateMessage(message); err != nil {
		return nil, err
	}
	data, err := json.Marshal(messageObject(message.ProtoReflect(), false))
	if len(data) > MaxEnvelopeBytes {
		return nil, fmt.Errorf("JSON envelope exceeds 4 MiB")
	}
	return data, err
}

func UnmarshalJSON(data []byte, destination proto.Message) error {
	if len(data) > MaxEnvelopeBytes {
		return fmt.Errorf("JSON envelope exceeds 4 MiB")
	}
	if destination == nil || !destination.ProtoReflect().IsValid() {
		return fmt.Errorf("destination is absent")
	}
	candidate := destination.ProtoReflect().New().Interface()
	if err := checkJSON(data, candidate.ProtoReflect().Descriptor(), 0); err != nil {
		return err
	}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: false, RecursionLimit: MaxDepth}).Unmarshal(data, candidate); err != nil {
		return err
	}
	if err := ValidateMessage(candidate); err != nil {
		return err
	}
	proto.Reset(destination)
	proto.Merge(destination, candidate)
	return nil
}

func MarshalBinary(message proto.Message) ([]byte, error) {
	if err := ValidateMessage(message); err != nil {
		return nil, err
	}
	// Deterministic protobuf encoding is not the RFC 8785 request-digest algorithm.
	return proto.MarshalOptions{Deterministic: true}.Marshal(message)
}

func UnmarshalBinary(data []byte, destination proto.Message) error {
	if len(data) > MaxEnvelopeBytes {
		return fmt.Errorf("binary envelope exceeds 4 MiB")
	}
	if destination == nil || !destination.ProtoReflect().IsValid() {
		return fmt.Errorf("destination is absent")
	}
	if err := checkBinary(data, destination.ProtoReflect().Descriptor(), 0); err != nil {
		return err
	}
	candidate := destination.ProtoReflect().New().Interface()
	if err := (proto.UnmarshalOptions{DiscardUnknown: false, RecursionLimit: MaxDepth}).Unmarshal(data, candidate); err != nil {
		return err
	}
	if err := ValidateMessage(candidate); err != nil {
		return err
	}
	proto.Reset(destination)
	proto.Merge(destination, candidate)
	return nil
}

func checkJSON(data []byte, descriptor protoreflect.MessageDescriptor, depth int) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	opening, err := decoder.Token()
	if err != nil {
		return err
	}
	if opening != json.Delim('{') {
		return fmt.Errorf("message must be an object")
	}
	if err := scanJSONObject(decoder, descriptor, depth, &decodeBudget{}); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("trailing JSON data")
	}
	return nil
}

// Read one token at a time: an oversized array is rejected before allocating a slice of its elements.
func scanJSONObject(decoder *json.Decoder, descriptor protoreflect.MessageDescriptor, depth int, budget *decodeBudget) error {
	if depth > MaxDepth {
		return fmt.Errorf("JSON exceeds maximum depth")
	}
	budget.messages++
	if budget.messages > MaxEnvelopeMessages {
		return fmt.Errorf("JSON message budget exceeded")
	}
	seen := map[protoreflect.FieldNumber]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		name, ok := token.(string)
		if !ok {
			return fmt.Errorf("object key must be a string")
		}
		field := descriptor.Fields().ByName(protoreflect.Name(name))
		if field == nil {
			return fmt.Errorf("unknown or noncanonical field %q", name)
		}
		if seen[field.Number()] {
			return fmt.Errorf("duplicate field %q", name)
		}
		seen[field.Number()] = true
		if field.IsList() {
			opening, err := decoder.Token()
			if err != nil {
				return err
			}
			if opening != json.Delim('[') {
				return fmt.Errorf("%s must be an array", name)
			}
			maximum := MaxListItems
			if proto.HasExtension(field.Options(), pb.E_MaxItems) {
				maximum = int(proto.GetExtension(field.Options(), pb.E_MaxItems).(uint32))
			}
			count := 0
			for decoder.More() {
				count++
				if count > maximum {
					return fmt.Errorf("%s exceeds %d items before decode", name, maximum)
				}
				if err := scanJSONValue(decoder, field, depth, budget); err != nil {
					return err
				}
			}
			closing, err := decoder.Token()
			if err != nil {
				return err
			}
			if closing != json.Delim(']') {
				return fmt.Errorf("invalid array closing delimiter")
			}
		} else if err := scanJSONValue(decoder, field, depth, budget); err != nil {
			return err
		}
	}
	closing, err := decoder.Token()
	if err != nil {
		return err
	}
	if closing != json.Delim('}') {
		return fmt.Errorf("invalid object closing delimiter")
	}
	return nil
}

func scanJSONValue(decoder *json.Decoder, field protoreflect.FieldDescriptor, depth int, budget *decodeBudget) error {
	budget.values++
	if budget.values > MaxEnvelopeValues {
		return fmt.Errorf("JSON value budget exceeded")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	if token == nil {
		if field.IsList() || !proto.GetExtension(field.Options(), pb.E_Nullable).(bool) {
			return fmt.Errorf("%s must not be null", field.Name())
		}
		return nil
	}
	switch field.Kind() {
	case protoreflect.MessageKind:
		if token != json.Delim('{') {
			return fmt.Errorf("%s must be an object", field.Name())
		}
		return scanJSONObject(decoder, field.Message(), depth+1, budget)
	case protoreflect.EnumKind:
		text, ok := token.(string)
		if !ok {
			return fmt.Errorf("enum %s must use its symbolic name", field.Name())
		}
		if field.Enum().Values().ByName(protoreflect.Name(text)) == nil {
			return fmt.Errorf("unknown enum %q", text)
		}
	case protoreflect.Uint64Kind:
		text, ok := token.(string)
		if !ok {
			return fmt.Errorf("uint64 %s must be a decimal string", field.Name())
		}
		number, err := strconv.ParseUint(text, 10, 64)
		if err != nil || strconv.FormatUint(number, 10) != text {
			return fmt.Errorf("noncanonical uint64 %s", field.Name())
		}
	default:
		if _, isContainer := token.(json.Delim); isContainer {
			return fmt.Errorf("%s must be a scalar", field.Name())
		}
	}
	return nil
}

// These budgets bound aggregate traversal before protobuf allocates nested objects.
const MaxEnvelopeMessages = 1 << 16
const MaxEnvelopeValues = 1 << 20

type decodeBudget struct{ messages, values int }

func checkBinary(data []byte, descriptor protoreflect.MessageDescriptor, depth int) error {
	return scanBinary(data, descriptor, depth, &decodeBudget{})
}

func scanBinary(data []byte, descriptor protoreflect.MessageDescriptor, depth int, budget *decodeBudget) error {
	if depth > MaxDepth {
		return fmt.Errorf("binary message exceeds maximum depth")
	}
	budget.messages++
	if budget.messages > MaxEnvelopeMessages {
		return fmt.Errorf("binary message budget exceeded")
	}
	seen := map[protoreflect.FieldNumber]bool{}
	oneofs := map[protoreflect.Name]bool{}
	items := map[protoreflect.FieldNumber]int{}
	for len(data) > 0 {
		number, kind, tagLen := protowire.ConsumeTag(data)
		if tagLen < 0 {
			return protowire.ParseError(tagLen)
		}
		f := descriptor.Fields().ByNumber(protoreflect.FieldNumber(number))
		if f == nil {
			return fmt.Errorf("unknown field number %d", number)
		}
		if !f.IsList() && seen[f.Number()] {
			return fmt.Errorf("duplicate field %s", f.FullName())
		}
		seen[f.Number()] = true
		if o := f.ContainingOneof(); o != nil && !o.IsSynthetic() {
			if oneofs[o.Name()] {
				return fmt.Errorf("multiple oneof variants in %s", o.Name())
			}
			oneofs[o.Name()] = true
		}
		countItem := func() error {
			budget.values++
			if budget.values > MaxEnvelopeValues {
				return fmt.Errorf("binary value budget exceeded")
			}
			if f.IsList() {
				items[f.Number()]++
				maximum := MaxListItems
				if proto.HasExtension(f.Options(), pb.E_MaxItems) {
					maximum = int(proto.GetExtension(f.Options(), pb.E_MaxItems).(uint32))
				}
				if items[f.Number()] > maximum {
					return fmt.Errorf("%s exceeds %d items before decode", f.FullName(), maximum)
				}
			}
			return nil
		}
		body := data[tagLen:]
		switch kind {
		case protowire.VarintType:
			value, n := protowire.ConsumeVarint(body)
			if n < 0 {
				return protowire.ParseError(n)
			}
			if err := checkVarint(f, value, n); err != nil {
				return err
			}
			if err := countItem(); err != nil {
				return err
			}
			data = body[n:]
		case protowire.BytesType:
			value, n := protowire.ConsumeBytes(body)
			if n < 0 {
				return protowire.ParseError(n)
			}
			switch f.Kind() {
			case protoreflect.MessageKind:
				if err := countItem(); err != nil {
					return err
				}
				if err := scanBinary(value, f.Message(), depth+1, budget); err != nil {
					return err
				}
			case protoreflect.StringKind, protoreflect.BytesKind:
				if err := countItem(); err != nil {
					return err
				}
			case protoreflect.Uint32Kind, protoreflect.Uint64Kind, protoreflect.EnumKind, protoreflect.BoolKind:
				if !f.IsList() {
					return fmt.Errorf("unexpected packed value for %s", f.FullName())
				}
				// Count the packed field itself as well, including an empty packed segment.
				budget.values++
				if budget.values > MaxEnvelopeValues {
					return fmt.Errorf("binary value budget exceeded")
				}
				for len(value) > 0 {
					scalar, length := protowire.ConsumeVarint(value)
					if length < 0 {
						return protowire.ParseError(length)
					}
					if err := checkVarint(f, scalar, length); err != nil {
						return err
					}
					if err := countItem(); err != nil {
						return err
					}
					value = value[length:]
				}
			default:
				return fmt.Errorf("unsupported wire type for %s", f.FullName())
			}
			data = body[n:]
		default:
			return fmt.Errorf("unsupported wire type for %s", f.FullName())
		}
	}
	return nil
}

// Validate raw numbers before generated decoders narrow uint32/enum or coerce bool values.
func checkVarint(field protoreflect.FieldDescriptor, value uint64, length int) error {
	switch field.Kind() {
	case protoreflect.Uint64Kind:
		return nil
	case protoreflect.Uint32Kind:
		if value > math.MaxUint32 {
			return fmt.Errorf("uint32 overflow in %s", field.FullName())
		}
	case protoreflect.EnumKind:
		if value == 0 || value > math.MaxInt32 || field.Enum().Values().ByNumber(protoreflect.EnumNumber(value)) == nil {
			return fmt.Errorf("unknown or out-of-range enum in %s", field.FullName())
		}
	case protoreflect.BoolKind:
		if value > 1 || length != 1 {
			return fmt.Errorf("noncanonical boolean in %s", field.FullName())
		}
	default:
		return fmt.Errorf("unexpected varint for %s", field.FullName())
	}
	return nil
}
