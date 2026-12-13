// Lab-only witness for the projected marker CRI enrollment received on stdin.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/tokenonaut/vetomesh/internal/observation"
	kjson "sigs.k8s.io/json"
)

func readEnrollment(input io.Reader) (observation.ProjectedCRIEnrollment, error) {
	var enrollment observation.ProjectedCRIEnrollment
	raw, readErr := io.ReadAll(io.LimitReader(input, 4097))
	issues, decodeErr := kjson.UnmarshalStrict(raw, &enrollment)
	if readErr != nil || len(raw) > 4096 || decodeErr != nil || len(issues) != 0 {
		return observation.ProjectedCRIEnrollment{}, errors.New("invalid CRI sample enrollment")
	}
	return enrollment, nil
}

func main() {
	enrollment, err := readEnrollment(os.Stdin)
	if err != nil || observation.VerifyProjectedMarkerCRI(context.Background(), enrollment) != nil {
		fmt.Fprintln(os.Stderr, "Scoped CRI sample failed.")
		os.Exit(1)
	}
}
