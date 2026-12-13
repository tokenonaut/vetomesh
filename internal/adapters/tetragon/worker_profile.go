package tetragon

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/tokenonaut/vetomesh/internal/trust/oci"
	"k8s.io/apimachinery/pkg/util/validation"
)

const WorkerProfileVersion = "enrolled-worker-v1"

// WorkerProfile pins one worker and its action-free fixture from protected installation.
// Both images name direct platform manifests. Aliases qualify only status reports.
type WorkerProfile struct {
	Version, LocalHostname, NodeName, NodeHostnameLabel string
	WorkloadNamespace, WorkloadPodName, WorkloadLabel   string
	WorkloadImage, SensorNamespace, SensorImage         string
	APIOrigin, APIServerKeyDigest                       string
	APICA                                               []byte
	WorkloadImageAlias, SensorImageAlias                *oci.PlatformImageAlias `json:",omitempty"`
}

var imageRef = regexp.MustCompile(`^[a-z0-9][a-z0-9./:_-]{1,253}@sha256:[a-f0-9]{64}$`)
var errWorkerAPI = errors.New("invalid enrolled worker API identity")

func validSHA256(s string) bool {
	return strings.HasPrefix(s, "sha256:") && hash.MatchString(strings.TrimPrefix(s, "sha256:"))
}

func (p WorkerProfile) Validate() error {
	if p.Version != WorkerProfileVersion || len(validation.IsDNS1123Subdomain(p.LocalHostname)) != 0 ||
		len(validation.IsDNS1123Subdomain(p.NodeName)) != 0 || len(validation.IsDNS1123Subdomain(p.WorkloadPodName)) != 0 ||
		len(validation.IsDNS1123Label(p.WorkloadNamespace)) != 0 || len(validation.IsDNS1123Label(p.SensorNamespace)) != 0 ||
		p.NodeHostnameLabel == "" || len(validation.IsValidLabelValue(p.NodeHostnameLabel)) != 0 ||
		p.WorkloadLabel == "" || len(validation.IsValidLabelValue(p.WorkloadLabel)) != 0 ||
		!imageRef.MatchString(p.WorkloadImage) || !imageRef.MatchString(p.SensorImage) {
		return errors.New("invalid enrolled worker profile")
	}
	if p.WorkloadImageAlias != nil {
		if _, ok := p.WorkloadImageAlias.Verify(p.WorkloadImage); !ok {
			return errors.New("invalid enrolled worker workload image alias")
		}
	}
	if p.SensorImageAlias != nil {
		if _, ok := p.SensorImageAlias.Verify(p.SensorImage); !ok {
			return errors.New("invalid enrolled worker sensor image alias")
		}
	}
	_, _, err := p.apiIdentity()
	return err
}

func (p WorkerProfile) MatchesWorkloadImage(reported string) bool {
	return matchesWorkerImage(reported, p.WorkloadImage, p.WorkloadImageAlias)
}

func (p WorkerProfile) MatchesSensorImage(reported string) bool {
	return matchesWorkerImage(reported, p.SensorImage, p.SensorImageAlias)
}

func matchesWorkerImage(reported, direct string, alias *oci.PlatformImageAlias) bool {
	reported = strings.TrimPrefix(reported, "docker-pullable://")
	if reported == direct {
		return true
	}
	if alias == nil || reported != alias.Reference {
		return false
	}
	_, ok := alias.Verify(direct)
	return ok
}

func cloneImageAlias(alias *oci.PlatformImageAlias) *oci.PlatformImageAlias {
	if alias == nil {
		return nil
	}
	return &oci.PlatformImageAlias{Reference: alias.Reference, Index: bytes.Clone(alias.Index),
		Manifest: bytes.Clone(alias.Manifest), Config: bytes.Clone(alias.Config)}
}

func (p WorkerProfile) apiIdentity() (*url.URL, *x509.CertPool, error) {
	u, err := url.Parse(p.APIOrigin)
	if err != nil || len(p.APIOrigin) > 1024 || u.Scheme != "https" || u.Hostname() == "" || p.APIOrigin != "https://"+u.Host ||
		strings.HasSuffix(u.Host, ":") || strings.Contains(u.Hostname(), "%") ||
		!validSHA256(p.APIServerKeyDigest) {
		return nil, nil, errWorkerAPI
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return nil, nil, errWorkerAPI
		}
	}
	if len(p.APICA) == 0 || len(p.APICA) > 256<<10 {
		return nil, nil, errWorkerAPI
	}
	roots := x509.NewCertPool()
	count := 0
	for rest := bytes.TrimSpace(p.APICA); len(rest) > 0; count++ {
		if count == 32 || !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, nil, errWorkerAPI
		}
		block, remaining := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, nil, errWorkerAPI
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.BasicConstraintsValid || !cert.IsCA {
			return nil, nil, errWorkerAPI
		}
		roots.AddCert(cert)
		rest = bytes.TrimSpace(remaining)
	}
	if count == 0 {
		return nil, nil, errWorkerAPI
	}
	return u, roots, nil
}
