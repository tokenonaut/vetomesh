//go:build !linux

package observation

import "errors"

func ReadAgentPresenceInput(string) ([]byte, error) {
	return nil, errors.New("protected agent presence enrollment requires Linux")
}
