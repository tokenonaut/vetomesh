//go:build !linux

package observation

import (
	"context"
	"errors"
)

func ReadRunningComponent(context.Context, string) (RunningComponentResult, error) {
	return UnknownRunningComponent("UNSUPPORTED_PLATFORM"), nil
}

func ServeComponentMountWitness(context.Context, string, int, int) error {
	return errors.New("component mount witness requires Linux")
}

func ReadComponentEvidenceInput(string) ([]byte, error) {
	return nil, errors.New("protected component evidence requires Linux")
}

func ProtectComponentEvidenceSource() (ComponentSourceGuard, error) {
	return ComponentSourceGuard{}, errors.New("protected component evidence requires Linux")
}

func (ComponentSourceGuard) ObserveComponentExecution(context.Context, string, bool, func(RunningComponentSample) error) (RunningComponentExit, error) {
	return RunningComponentExit{}, errors.New("component execution evidence requires Linux")
}
