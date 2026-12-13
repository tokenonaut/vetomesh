package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/tokenonaut/vetomesh/internal/observation"
	"github.com/tokenonaut/vetomesh/internal/operator"
	"github.com/tokenonaut/vetomesh/internal/scenario"
	"github.com/tokenonaut/vetomesh/internal/trust/oci"
)

func qualifyTarget(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("qualify-target", flag.ContinueOnError)
	origin := flags.String("kube-api", "", "Kubernetes API HTTPS origin")
	namespace := flags.String("namespace", "", "MitigationDeployment policy namespace")
	name := flags.String("name", "", "MitigationDeployment name")
	enrollment := flags.String("enrollment", "", "administrator Kubernetes observations enrollment")
	ca := flags.String("kube-ca", "", "Kubernetes API CA PEM file")
	token := flags.String("kube-token", "", "scoped Kubernetes named object reader token file")
	var runtime targetFlags
	runtime.register(flags)
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || *origin == "" || *namespace == "" || *name == "" {
		return errors.New("qualify-target requires administrator enrollment, Kubernetes selection and runtime credentials")
	}
	input, err := runtime.load(*enrollment, *ca, *token)
	if err != nil {
		return err
	}
	observer, err := input.kubernetesIntent(*origin, *namespace, *name, *ca, *token)
	if err != nil {
		return err
	}
	ctx, stop := input.watch(ctx)
	defer stop()
	enc := json.NewEncoder(out)
	var report operator.TargetEvidence
	var outputErr error
	target, err := observer.QualifyTarget(ctx, input.enrollment, input.config, input.current, func(challenge operator.TargetChallenge) error {
		outputErr = publishTargetChallenge(enc, challenge)
		return outputErr
	})
	if outputErr != nil {
		return outputErr
	}
	if err == nil {
		var admitted operator.TargetAdmission
		admitted, err = target.Check(ctx)
		if err == nil {
			admitted, err = admitted.ConfirmEnrollment()
		}
		if err == nil {
			err = admitted.WithCurrent(ctx, func(evidence operator.TargetEvidence) error {
				report = evidence
				return nil
			})
		}
	}
	if err != nil {
		reason := "runtime_or_kubernetes_evidence_unavailable"
		if errors.Is(err, errTargetEnrollmentChanged) || errors.Is(context.Cause(ctx), errTargetEnrollmentChanged) {
			reason = "administrator_inputs_changed"
		}
		return enc.Encode(struct {
			targetState
			Reason string `json:"reason"`
		}{targetState: targetState{EvidenceState: "OBSERVATION_CANDIDATE", BootCorrelation: "UNKNOWN"}, Reason: reason})
	}
	return enc.Encode(struct {
		targetState
		operator.TargetEvidence
	}{targetState: targetState{EvidenceState: "TARGET_EVIDENCE_VERIFIED", BootCorrelation: "VERIFIED"}, TargetEvidence: report})
}

type targetState struct {
	EvidenceState        string `json:"evidenceState"`
	BootCorrelation      string `json:"bootCorrelation"`
	ActivationAuthorized bool   `json:"activationAuthorized"`
}

func publishTargetChallenge(enc *json.Encoder, challenge operator.TargetChallenge) error {
	return enc.Encode(struct {
		targetState
		operator.TargetChallenge
	}{targetState: targetState{EvidenceState: "WAITING_FOR_RUNTIME", BootCorrelation: "UNKNOWN"}, TargetChallenge: challenge})
}

const defaultRuntimeListener = "127.0.0.1:0"

type targetFlags struct {
	enrollment, podToken, nodeToken, ca, cert, key, listen string
}

func (f *targetFlags) register(flags *flag.FlagSet) {
	flags.StringVar(&f.listen, "listen", defaultRuntimeListener, "runtime mTLS listener address")
	flags.StringVar(&f.enrollment, "runtime-enrollment", "", "administrator runtime source enrollment")
	flags.StringVar(&f.podToken, "pod-list-token", "", "namespaced Pod LIST and WATCH reader token file")
	flags.StringVar(&f.nodeToken, "node-list-token", "", "cluster Node LIST and WATCH reader token file")
	flags.StringVar(&f.ca, "runtime-ca", "", "enrolled runtime client CA PEM file")
	flags.StringVar(&f.cert, "runtime-cert", "", "operator runtime listener certificate PEM file")
	flags.StringVar(&f.key, "runtime-key", "", "operator runtime listener private key PEM file")
}

func (f targetFlags) configured() bool {
	return f.enrollment != "" || f.podToken != "" || f.nodeToken != "" ||
		f.ca != "" || f.cert != "" || f.key != "" || f.listen != defaultRuntimeListener
}

type targetInput struct {
	enrollment       operator.Enrollment
	config           observation.BindingReadConfig
	pinnedEnrollment []byte
	current          func() error
}

func (i *targetInput) kubernetesIntent(origin, namespace, name, ca, token string) (*operator.KubernetesIntent, error) {
	if i == nil {
		return operator.NewKubernetesIntent(origin, namespace, name, ca, token)
	}
	return operator.NewKubernetesIntentWithCA(origin, namespace, name, token, i.config.KubernetesCA)
}

var errTargetEnrollmentChanged = errors.New("administrator enrollment or credential changed")

func (f targetFlags) load(enrollment, ca, token string) (targetInput, error) {
	files := []struct {
		name, path string
		max        int64
		read       func(string, int64) ([]byte, error)
	}{
		{"enrollment", enrollment, scenario.MaxInputBytes, readTargetInput},
		{"runtime-enrollment", f.enrollment, scenario.MaxInputBytes, readTargetInput},
		{"kube-ca", ca, 256 << 10, operator.ReadKubernetesCredential},
		{"kube-token", token, 16 << 10, operator.ReadKubernetesCredential},
		{"pod-list-token", f.podToken, 16 << 10, operator.ReadKubernetesCredential},
		{"node-list-token", f.nodeToken, 16 << 10, operator.ReadKubernetesCredential},
		{"runtime-ca", f.ca, 256 << 10, readTargetInput},
		{"runtime-cert", f.cert, 256 << 10, readTargetInput},
		{"runtime-key", f.key, 256 << 10, readTargetInput},
	}
	data := make(map[string][]byte, len(files))
	for _, file := range files {
		raw, err := file.read(file.path, file.max)
		if err != nil {
			return targetInput{}, errors.New("cannot read required administrator input --" + file.name)
		}
		data[file.name] = raw
	}
	cfg := observation.BindingReadConfig{
		Listen: f.listen, KubernetesCA: data["kube-ca"], RuntimeCA: data["runtime-ca"],
		PodToken: strings.TrimSpace(string(data["pod-list-token"])), NodeToken: strings.TrimSpace(string(data["node-list-token"])),
	}
	input := targetInput{pinnedEnrollment: data["enrollment"]}
	if readJSON(bytes.NewReader(input.pinnedEnrollment), &input.enrollment) != nil || input.enrollment.Validate() != nil ||
		readJSON(bytes.NewReader(data["runtime-enrollment"]), &cfg.Enrollment) != nil {
		return targetInput{}, errors.New("invalid administrator enrollment")
	}
	cert, err := tls.X509KeyPair(data["runtime-cert"], data["runtime-key"])
	if err != nil {
		return targetInput{}, errors.New("invalid operator runtime listener credentials")
	}
	cfg.ServerCertificate = cert
	input.config = cfg
	var withdrawn atomic.Bool
	input.current = func() error {
		if withdrawn.Load() {
			return errTargetEnrollmentChanged
		}
		for _, file := range files {
			raw, err := file.read(file.path, file.max)
			if err != nil || !bytes.Equal(raw, data[file.name]) {
				withdrawn.Store(true)
				return errTargetEnrollmentChanged
			}
		}
		if withdrawn.Load() {
			return errTargetEnrollmentChanged
		}
		return nil
	}
	return input, nil
}

func readTargetInput(path string, limit int64) ([]byte, error) {
	if runtime.GOOS == "linux" {
		return oci.ReadSidecar(path, limit)
	}
	invalid := errors.New("runtime target input must be a bounded regular file")
	if path == "" {
		return nil, invalid
	}
	// These files live in an administrator-owned configuration directory.
	// OpenRoot confines lookup and SameFile guards replacement between reads.
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, invalid
	}
	defer root.Close()
	name := filepath.Base(path)
	original, err := root.Lstat(name)
	if err != nil || !original.Mode().IsRegular() {
		return nil, invalid
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, invalid
	}
	defer file.Close()
	current, err := file.Stat()
	if err != nil || !current.Mode().IsRegular() || !os.SameFile(original, current) {
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > limit {
		return nil, invalid
	}
	return raw, nil
}

func (i targetInput) watch(parent context.Context) (context.Context, func()) {
	ctx, timeout := context.WithTimeout(parent, 10*time.Second)
	ctx, cancel := context.WithCancelCause(ctx)
	go func() {
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if err := i.current(); err != nil {
					cancel(err)
					return
				}
			}
		}
	}()
	return ctx, func() { cancel(nil); timeout() }
}
