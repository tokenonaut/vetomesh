package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/tokenonaut/vetomesh/internal/domain"
	"github.com/tokenonaut/vetomesh/internal/trust"
	"github.com/tokenonaut/vetomesh/internal/trust/oci"
	"github.com/tokenonaut/vetomesh/internal/trust/receipt"
	"github.com/tokenonaut/vetomesh/internal/trust/signatures"
)

type verificationReport struct {
	Scope                string            `json:"scope"`
	Verified             bool              `json:"verified"`
	ActivationAuthorized bool              `json:"activationAuthorized"`
	Code                 domain.ErrorCode  `json:"code,omitempty"`
	Message              string            `json:"message,omitempty"`
	Digest               string            `json:"digest,omitempty"`
	ValidUntil           string            `json:"validUntil,omitempty"`
	Evidence             *receipt.Evidence `json:"evidence,omitempty"`
}

func runVerify(args []string, out io.Writer) int {
	report, code := verifyArgs(args)
	report.Scope = "BUNDLE_TRUST"
	if err := json.NewEncoder(out).Encode(report); err != nil {
		fmt.Fprintln(os.Stderr, "trust result could not be written")
		return 2
	}
	return code
}

func verifyArgs(args []string) (verificationReport, int) {
	flags := flag.NewFlagSet("verify", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var ref trust.BundleRef
	var registry bool
	flags.BoolVar(&registry, "registry", false, "pull a pinned manifest over HTTPS")
	var policy, publisher, attestation string
	flags.StringVar(&ref.Layout, "layout", "", "OCI image layout directory")
	flags.StringVar(&ref.Repository, "repository", "", "registry and repository")
	flags.StringVar(&ref.Digest, "digest", "", "pinned manifest digest")
	flags.StringVar(&policy, "policy", "", "locally trusted policy file")
	flags.StringVar(&publisher, "publisher", "", "publisher envelope file")
	flags.StringVar(&attestation, "attestation", "", "external validation envelope file")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || (ref.Layout != "") == registry || ref.Repository == "" || ref.Digest == "" || policy == "" || publisher == "" || attestation == "" {
		return verificationReport{Code: domain.CodeInvalidArgument, Message: "usage: vetomesh verify (--layout DIR | --registry) --repository REGISTRY/PATH --digest sha256:HEX --policy FILE --publisher FILE --attestation FILE"}, 2
	}
	var snapshot trust.TrustSnapshot
	for _, input := range []struct {
		name, path string
		target     *[]byte
	}{{"policy", policy, &snapshot.Policy}, {"publisher", publisher, &snapshot.Publisher}, {"attestation", attestation, &snapshot.Attestation}} {
		data, err := oci.ReadSidecar(input.path, signatures.MaxDocumentBytes)
		if err != nil {
			return verificationReport{Code: domain.CodeInvalidArgument, Message: input.name + " input: " + err.Error()}, 2
		}
		*input.target = data
	}
	snapshot.Now = time.Now
	var bundle domain.VerifiedBundle
	var err error
	if registry {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		bundle, err = trust.VerifyRemoteBundle(ctx, ref, snapshot)
	} else {
		bundle, err = trust.VerifyBundle(ref, snapshot)
	}
	if err != nil {
		var rejection *domain.Error
		if errors.As(err, &rejection) {
			return verificationReport{Code: rejection.Code, Message: rejection.Message}, 1
		}
		return verificationReport{Code: domain.CodeValidationFailed, Message: "release verification failed"}, 1
	}
	evidence := bundle.Evidence()
	return verificationReport{Verified: true, Digest: bundle.Reference().GetDigest(), ValidUntil: bundle.ValidUntil().UTC().Format(time.RFC3339Nano), Evidence: &evidence}, 0
}
