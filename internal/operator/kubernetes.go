package operator

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	api "github.com/tokenonaut/vetomesh/api/kubernetes/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	kjson "sigs.k8s.io/json"
)

const (
	kubeReadTimeout     = 8 * time.Second
	kubeWatchSeconds    = 30
	kubeWatchGrace      = 10 * time.Second
	kubeRetryDelay      = 500 * time.Millisecond
	kubeRefreshInterval = 5 * time.Second
	kubeMaxResponse     = 2 << 20
)

// ErrKubernetesReadUnavailable identifies failed transport or transient HTTP reads.
var ErrKubernetesReadUnavailable = errors.New("Kubernetes API read unavailable")

var (
	errKubeWatchRollover = errors.New("Kubernetes watch completed its requested lifetime")
	errKubeProtocol      = errors.New("invalid Kubernetes intent response")
	bearerToken          = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)
)

// KubernetesIntent reads a single named deployment using an enrolled API origin.
type KubernetesIntent struct {
	client          *http.Client
	endpoint        url.URL
	namespace, name string
	tokenFile       string
	watchSeconds    int
}

// NewKubernetesIntent trusts only the configured API CA and reads the bearer
// file per request so projected service-account credentials can rotate.
func NewKubernetesIntent(origin, namespace, name, caFile, tokenFile string) (*KubernetesIntent, error) {
	pem, err := ReadKubernetesCredential(caFile, 256<<10)
	if err != nil {
		return nil, errors.New("cannot load Kubernetes API CA certificates")
	}
	return NewKubernetesIntentWithCA(origin, namespace, name, tokenFile, pem)
}

// NewKubernetesIntentWithCA accepts the administrator-pinned CA snapshot used
// by the independent LIST readers and the named-object reader.
func NewKubernetesIntentWithCA(origin, namespace, name, tokenFile string, pem []byte) (*KubernetesIntent, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || origin != "https://"+u.Host ||
		strings.HasSuffix(u.Host, ":") || strings.Contains(u.Hostname(), "%") ||
		len(validation.IsDNS1123Label(namespace)) != 0 || len(validation.IsDNS1123Subdomain(name)) != 0 || tokenFile == "" {
		return nil, errors.New("Kubernetes requires an HTTPS origin, namespace, deployment name, CA and bearer token file")
	}
	roots := x509.NewCertPool()
	if len(pem) > 256<<10 || !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("cannot load Kubernetes API CA certificates")
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		DialContext:         dialer.DialContext,
		TLSClientConfig:     &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: kubeReadTimeout,
		MaxResponseHeaderBytes: 64 << 10, IdleConnTimeout: 30 * time.Second,
	}
	u.Path = "/apis/" + api.SchemeGroupVersion.String() + "/namespaces/" + namespace + "/mitigationdeployments"
	return &KubernetesIntent{
		client:   &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		endpoint: *u, namespace: namespace, name: name, tokenFile: tokenFile, watchSeconds: kubeWatchSeconds,
	}, nil
}

// ReadKubernetesCredential reads a bounded regular credential file from an
// administrator-controlled path, including a kubelet projected symlink.
func ReadKubernetesCredential(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("Kubernetes credential file is unavailable")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("Kubernetes credential file is unavailable")
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !current.Mode().IsRegular() || !os.SameFile(info, current) {
		return nil, errors.New("Kubernetes credential file changed during open")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) == 0 || int64(len(data)) > limit {
		return nil, errors.New("Kubernetes credential file is invalid")
	}
	return data, nil
}

type kubeStatus int

func (s kubeStatus) Error() string { return fmt.Sprintf("Kubernetes intent read returned HTTP %d", s) }

func (k *KubernetesIntent) read(ctx context.Context, individual bool, rv string) (io.ReadCloser, error) {
	u := k.endpoint
	if individual {
		u.Path += "/" + k.name
	} else {
		q := url.Values{"fieldSelector": {"metadata.name=" + k.name}}
		if rv != "" {
			q.Set("watch", "true")
			q.Set("resourceVersion", rv)
			q.Set("allowWatchBookmarks", "true")
			q.Set("timeoutSeconds", strconv.Itoa(k.watchSeconds))
		}
		u.RawQuery = q.Encode()
	}
	return k.readURL(ctx, u)
}

func (k *KubernetesIntent) request(ctx context.Context, method string, u url.URL, body io.Reader) (*http.Request, error) {
	raw, err := ReadKubernetesCredential(k.tokenFile, 16<<10)
	if err != nil {
		return nil, err
	}
	token := strings.TrimSpace(string(raw))
	if !bearerToken.MatchString(token) {
		return nil, errors.New("invalid Kubernetes bearer token")
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, errors.New("cannot construct Kubernetes request")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	return req, nil
}

func (k *KubernetesIntent) readURL(ctx context.Context, u url.URL) (io.ReadCloser, error) {
	req, err := k.request(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := k.client.Do(req)
	if err != nil {
		return nil, errors.Join(ErrKubernetesReadUnavailable, ctx.Err())
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		status := kubeStatus(resp.StatusCode)
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests {
			return nil, errors.Join(ErrKubernetesReadUnavailable, status)
		}
		return nil, status
	}
	return resp.Body, nil
}

func decodeKubernetes(raw []byte, dst any) error {
	problems, err := kjson.UnmarshalStrict(raw, dst)
	if err != nil || len(problems) != 0 {
		return errKubeProtocol
	}
	return nil
}

func validVersion(v string) bool { return len(v) <= 4096 && present(v) && v != "0" }

func (k *KubernetesIntent) deployment(raw json.RawMessage) (*api.MitigationDeployment, error) {
	var d api.MitigationDeployment
	if err := decodeKubernetes(raw, &d); err != nil || d.APIVersion != api.SchemeGroupVersion.String() ||
		d.Kind != "MitigationDeployment" || d.Namespace != k.namespace || d.Name != k.name ||
		!present(string(d.UID)) || d.Generation <= 0 || !validVersion(d.ResourceVersion) {
		return nil, errKubeProtocol
	}
	return &d, nil
}

func readKubernetesJSON(body io.ReadCloser) ([]byte, error) {
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, kubeMaxResponse+1))
	if err != nil {
		return nil, ErrKubernetesReadUnavailable
	}
	if len(data) > kubeMaxResponse {
		return nil, errKubeProtocol
	}
	return data, nil
}

// Compare the typed wire values, excluding internal protobuf caches.
func sameKubernetesJSON(a, b any) bool {
	left, err := json.Marshal(a)
	if err != nil {
		return false
	}
	right, err := json.Marshal(b)
	return err == nil && bytes.Equal(left, right)
}

func (k *KubernetesIntent) list(ctx context.Context) (*api.MitigationDeployment, string, error) {
	ctx, cancel := context.WithTimeout(ctx, kubeReadTimeout)
	defer cancel()
	body, err := k.read(ctx, false, "")
	if err != nil {
		return nil, "", err
	}
	raw, err := readKubernetesJSON(body)
	var list struct {
		metav1.TypeMeta `json:",inline"`
		Metadata        metav1.ListMeta   `json:"metadata"`
		Items           []json.RawMessage `json:"items"`
	}
	if err != nil || decodeKubernetes(raw, &list) != nil || list.APIVersion != api.SchemeGroupVersion.String() ||
		list.Kind != "MitigationDeploymentList" || !validVersion(list.Metadata.ResourceVersion) ||
		list.Metadata.Continue != "" || list.Items == nil || len(list.Items) > 1 {
		return nil, "", errKubeProtocol
	}
	if len(list.Items) == 0 {
		return nil, list.Metadata.ResourceVersion, nil
	}
	d, err := k.deployment(list.Items[0])
	return d, list.Metadata.ResourceVersion, err
}

// Confirm performs a most-recent read after the preview's verification work.
// A nil deployment asks whether the previously observed absence still holds.
func (k *KubernetesIntent) Confirm(ctx context.Context, d *api.MitigationDeployment) error {
	ctx, cancel := context.WithTimeout(ctx, kubeReadTimeout)
	defer cancel()
	body, err := k.read(ctx, true, "")
	if d == nil && errors.Is(err, kubeStatus(http.StatusNotFound)) {
		return nil
	}
	if err != nil {
		return err
	}
	raw, err := readKubernetesJSON(body)
	if err != nil {
		return err
	}
	current, err := k.deployment(raw)
	if err != nil {
		return err
	}
	if d == nil || current.UID != d.UID || current.Generation != d.Generation || current.ResourceVersion != d.ResourceVersion ||
		current.DeletionTimestamp != nil || !sameKubernetesJSON(current.Spec, d.Spec) {
		return errors.New("Kubernetes intent changed during reconciliation")
	}
	return nil
}

// IntentRead describes the selected deployment or the reason it is unavailable.
type IntentRead struct {
	Deployment *api.MitigationDeployment
	Reason     string
}

// Run advances the cursor in stream order, reconnects at the last accepted
// resource version and clears the cached intent before relisting on expiration.
func (k *KubernetesIntent) Run(ctx context.Context, reconcile func(context.Context, IntentRead) error) error {
	defer k.client.CloseIdleConnections()
	var state *api.MitigationDeployment
	var cursor string
	for ctx.Err() == nil {
		var sourceErr, reconcileErr error
		if cursor == "" {
			state, cursor, sourceErr = k.list(ctx)
			if sourceErr != nil {
				cursor = ""
			}
		}
		if sourceErr == nil {
			sourceErr, reconcileErr = k.watch(ctx, &state, &cursor, reconcile)
		}
		if reconcileErr != nil {
			return reconcileErr
		}
		if ctx.Err() != nil {
			break
		}
		if errors.Is(sourceErr, errKubeWatchRollover) {
			continue
		}
		reason := "intent_source_unavailable"
		switch {
		case errors.Is(sourceErr, kubeStatus(http.StatusGone)):
			state, cursor = nil, ""
			reason = "resource_version_expired"
		case errors.Is(sourceErr, errKubeProtocol):
			state, cursor = nil, ""
			reason = "intent_response_invalid"
		case errors.Is(sourceErr, kubeStatus(http.StatusUnauthorized)), errors.Is(sourceErr, kubeStatus(http.StatusForbidden)):
			reason = "intent_access_denied"
		}
		if err := reconcile(ctx, IntentRead{Reason: reason}); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
		case <-time.After(kubeRetryDelay):
		}
	}
	return reconcile(ctx, IntentRead{Reason: "reconciliation_stopped"})
}

func (k *KubernetesIntent) watch(ctx context.Context, state **api.MitigationDeployment, cursor *string, reconcile func(context.Context, IntentRead) error) (sourceErr, reconcileErr error) {
	lifetime := time.Duration(k.watchSeconds) * time.Second
	ctx, cancel := context.WithTimeout(ctx, lifetime+kubeWatchGrace)
	defer cancel()
	start := time.Now()
	body, err := k.read(ctx, false, *cursor)
	if err != nil {
		return err, nil
	}
	defer body.Close()
	lines := make(chan []byte)
	var streamErr error // Written before closing lines and read only after closure.
	go func() {
		defer close(lines)
		scan := bufio.NewScanner(body)
		scan.Buffer(make([]byte, 4096), kubeMaxResponse)
		for scan.Scan() {
			select {
			case lines <- []byte(scan.Text()):
			case <-ctx.Done():
				return
			}
		}
		streamErr = scan.Err()
		if errors.Is(streamErr, bufio.ErrTooLong) {
			streamErr = errKubeProtocol
		}
	}()
	publish := func() error {
		if *state == nil {
			if err := k.Confirm(ctx, nil); err != nil {
				return reconcile(ctx, IntentRead{Reason: "intent_absence_unconfirmed"})
			}
			return reconcile(ctx, IntentRead{Reason: "intent_absent"})
		}
		return reconcile(ctx, IntentRead{Deployment: *state})
	}
	if err := publish(); err != nil {
		return nil, err
	}
	ticker := time.NewTicker(kubeRefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err(), nil
		case <-ticker.C:
			if err := publish(); err != nil {
				return nil, err
			}
		case line, ok := <-lines:
			if !ok {
				if streamErr != nil {
					return streamErr, nil
				}
				if ctx.Err() == nil && time.Since(start) >= lifetime {
					return errKubeWatchRollover, nil
				}
				return io.EOF, nil
			}
			changed, err := k.advance(line, state, cursor)
			if err != nil {
				return err, nil
			}
			if changed {
				if err := publish(); err != nil {
					return nil, err
				}
			}
		}
	}
}

func (k *KubernetesIntent) advance(line []byte, state **api.MitigationDeployment, cursor *string) (bool, error) {
	var event struct {
		Type   string          `json:"type"`
		Object json.RawMessage `json:"object"`
	}
	if err := decodeKubernetes(line, &event); err != nil {
		return false, err
	}
	switch event.Type {
	case "ERROR":
		var status metav1.Status
		if err := decodeKubernetes(event.Object, &status); err != nil || status.Code < 400 {
			return false, errKubeProtocol
		}
		return false, kubeStatus(status.Code)
	case "BOOKMARK":
		var bookmark metav1.PartialObjectMetadata
		if err := decodeKubernetes(event.Object, &bookmark); err != nil || !validVersion(bookmark.ResourceVersion) {
			return false, errKubeProtocol
		}
		*cursor = bookmark.ResourceVersion
		return false, nil
	case "ADDED", "MODIFIED", "DELETED":
		d, err := k.deployment(event.Object)
		if err != nil {
			return false, err
		}
		if event.Type != "DELETED" && *state != nil && d.ResourceVersion == (*state).ResourceVersion {
			if !sameKubernetesJSON(d, *state) {
				return false, errKubeProtocol
			}
			return false, nil
		}
		if event.Type == "ADDED" {
			if *state != nil {
				return false, errKubeProtocol
			}
		} else if *state == nil || (*state).UID != d.UID {
			return false, errKubeProtocol
		}
		*cursor = d.ResourceVersion
		if event.Type == "DELETED" {
			*state = nil
		} else {
			*state = d
		}
		return true, nil
	default:
		return false, errKubeProtocol
	}
}
