//go:build !linux

package channel

import (
	"context"
	"errors"
	"time"
)

func Initialize(context.Context, string, time.Time) error {
	return errors.New("durable channel state requires Linux")
}

func (s State) advance(context.Context, func(*diskState, time.Time) error) error {
	return errors.New("durable channel state requires Linux")
}
