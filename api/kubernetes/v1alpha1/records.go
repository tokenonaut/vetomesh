package v1alpha1

import (
	"fmt"
	"reflect"

	"github.com/tokenonaut/vetomesh/pkg/plugin"
	"google.golang.org/protobuf/proto"
)

// ABIRecord preserves ABI JSON inside a Kubernetes resource. T is a generated message pointer.
// This wrapper validates representation; it grants no activation or Kubernetes permissions.
type ABIRecord[T proto.Message] struct{ Message T }

func (r ABIRecord[T]) MarshalJSON() ([]byte, error) { return plugin.MarshalJSON(r.Message) }
func (r *ABIRecord[T]) UnmarshalJSON(data []byte) error {
	if reflect.TypeFor[T]().Kind() != reflect.Pointer {
		return fmt.Errorf("ABIRecord requires a generated message pointer")
	}
	var zero T
	candidate := zero.ProtoReflect().New().Interface().(T)
	if err := plugin.UnmarshalJSON(data, candidate); err != nil {
		return err
	}
	r.Message = candidate
	return nil
}
func (r *ABIRecord[T]) DeepCopy() *ABIRecord[T] {
	if r == nil {
		return nil
	}
	result := new(ABIRecord[T])
	message := proto.Message(r.Message)
	if message != nil && message.ProtoReflect().IsValid() {
		result.Message = proto.Clone(r.Message).(T)
	}
	return result
}
