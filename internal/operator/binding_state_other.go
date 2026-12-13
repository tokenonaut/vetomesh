//go:build !linux

package operator

import "errors"

type bindingStateDir struct{}

var errBindingWriterPlatform = errors.New("durable binding writer state requires Linux")

func openBindingState(string) (*bindingStateDir, error)     { return nil, errBindingWriterPlatform }
func (*bindingStateDir) close()                             {}
func (*bindingStateDir) readDurable(string) (string, error) { return "", errBindingWriterPlatform }
func (*bindingStateDir) create(string, string) error        { return errBindingWriterPlatform }
