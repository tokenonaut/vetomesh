// Package kubeinventory collects read-only diagnostic views of one Kubernetes
// resource scope. It provides neither a cross-resource roster nor evidence of
// policy applicability, enforcement, or collector identity.
package kubeinventory

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	pageSize         = 128
	maxPages         = 96
	maxAttempts      = 3
	maxRows          = 10_000
	maxListedSlots   = 32_768
	listBytes        = 8 << 20
	eventBytes       = 1 << 20
	watchBytes       = 32 << 20
	opaqueBytes      = 4096
	identityBytes    = 253
	pageTimeout      = 8 * time.Second
	bootstrapTimeout = 45 * time.Second
	watchTimeout     = 20 * time.Second
)

const (
	WorkerNodeLabel = "vetomesh.security.example/observe-worker"
	WorkerPodLabel  = "vetomesh.security.example/observe-workload"
)

var (
	ErrConfiguration = errors.New("invalid Kubernetes inventory configuration")
	ErrBusy          = errors.New("collector cycle already active")
	ErrExpired       = errors.New("Kubernetes inventory resource version expired")
	ErrLimit         = errors.New("Kubernetes inventory limit exceeded")
	ErrProtocol      = errors.New("invalid Kubernetes inventory response")
	ErrTransport     = errors.New("Kubernetes inventory transport failed")
	ErrWatchClosed   = errors.New("Kubernetes inventory WATCH closed")
)

type StatusError struct{ Code int }

func (e *StatusError) Error() string        { return fmt.Sprintf("Kubernetes inventory status %d", e.Code) }
func (e *StatusError) Is(target error) bool { return target == ErrExpired && e.Code == http.StatusGone }

// Row is an identity hint. NodeName is a Pod scheduling reference, not a UID;
// BootID is reported by the Node object and is not authenticated agent evidence.
type Row struct {
	Name                            string
	UID                             string
	Namespace                       string
	NodeName                        string
	BootID                          string
	HostnameLabel, ObservationLabel string
	WorkerReservationLabel          string `json:",omitempty"`
	Deleting                        bool
}

// Snapshot is a copy sampled at SampledAt. Live means WATCH was accepted,
// no failure had been observed, and its local deadline had not passed at that
// instant. It does not assert up-to-date rows or any lasting authorization.
type Snapshot struct {
	Generation          uint64
	ListResourceVersion string
	ListStartedAt       time.Time
	SampledAt           time.Time
	Live                bool
	Rows                []Row
}

type publication struct {
	generation      uint64
	resourceVersion string
	startedAt       time.Time
	completedAt     time.Time
	tlsValidUntil   time.Time
	deadline        time.Time
	live            bool
	rows            map[string]Row
	// These values describe the original completed LIST, not its WATCH view.
	listedRows     map[string]Row
	listDigest     *[sha256.Size]byte
	listedPodSlots map[string][]podSlot // keyed by the original Pod UID
	watchChanged   bool
}

// Collector owns exactly one scope. Use separate collectors for different
// namespaces and Nodes; their versions and samples cannot be ordered together.
type Collector struct {
	client            *http.Client
	endpoint          url.URL
	namespace         string
	objectKind        string
	workerObservation bool
	runMu             sync.Mutex
	mu                sync.RWMutex
	generation        uint64
	published         *publication
}

// NewPods binds to a single namespace's core-v1 Pod LIST and WATCH endpoints.
// The trusted injected client must verify TLS for the intended origin and supply
// any credentials via its transport. It is not modified; redirects are disabled
// in the collector's copy. Origin is an HTTPS origin without path or credentials.
func NewPods(client *http.Client, origin, namespace string) (*Collector, error) {
	if !validNamespace(namespace) {
		return nil, ErrConfiguration
	}
	return newCollector(client, origin, "/api/v1/namespaces/"+namespace+"/pods", "Pod", namespace)
}

// NewNodes binds to the cluster-scoped core-v1 Node LIST and WATCH endpoint.
func NewNodes(client *http.Client, origin string) (*Collector, error) {
	return newCollector(client, origin, "/api/v1/nodes", "Node", "")
}

// NewWorkerObservation captures the reservation labels alongside the original
// LIST identities. Existing diagnostic callers retain their original projection.
func NewWorkerObservation(podClient, nodeClient *http.Client, origin, namespace string) (*Collector, *Collector, error) {
	pods, err := NewPods(podClient, origin, namespace)
	if err != nil {
		return nil, nil, err
	}
	nodes, err := NewNodes(nodeClient, origin)
	if err != nil {
		return nil, nil, err
	}
	pods.workerObservation, nodes.workerObservation = true, true
	return pods, nodes, nil
}

func newCollector(client *http.Client, origin, path, kind, namespace string) (*Collector, error) {
	base, err := url.Parse(origin)
	if err != nil || client == nil || base.Scheme != "https" || base.Hostname() == "" ||
		(base.Path != "" && base.Path != "/") || base.RawPath != "" || base.User != nil ||
		base.RawQuery != "" || base.ForceQuery || base.Fragment != "" || base.Opaque != "" {
		return nil, ErrConfiguration
	}
	base.Path = path
	copyClient := &http.Client{
		Transport: client.Transport,
		Timeout:   client.Timeout,
		// Do not share a cookie jar with the adapter. A trusted transport supplies
		// request authentication if required.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &Collector{client: copyClient, endpoint: *base, namespace: namespace, objectKind: kind}, nil
}

func validNamespace(s string) bool {
	if len(s) == 0 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func validToken(s string, max int) bool {
	return s != "" && len(s) <= max && !strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	})
}

func (c *Collector) Latest() (Snapshot, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	p := c.published
	if p == nil {
		return Snapshot{}, false
	}
	now := time.Now()
	result := Snapshot{
		Generation: p.generation, ListResourceVersion: p.resourceVersion, ListStartedAt: p.startedAt,
		SampledAt: now, Live: p.live && now.Before(p.deadline), Rows: make([]Row, 0, len(p.rows)),
	}
	for _, row := range p.rows {
		result.Rows = append(result.Rows, row)
	}
	sort.Slice(result.Rows, func(i, j int) bool { return result.Rows[i].Name < result.Rows[j].Name })
	return result, true
}

type identity struct {
	Labels            map[string]string `json:"labels"`
	DeletionTimestamp *string           `json:"deletionTimestamp"`
	Name              string            `json:"name"`
	UID               string            `json:"uid"`
	Namespace         string            `json:"namespace"`
}
type object struct {
	APIVersion string   `json:"apiVersion"`
	Kind       string   `json:"kind"`
	Metadata   identity `json:"metadata"`
	Spec       struct {
		NodeName            string          `json:"nodeName"`
		Containers          json.RawMessage `json:"containers"`
		InitContainers      json.RawMessage `json:"initContainers"`
		EphemeralContainers json.RawMessage `json:"ephemeralContainers"`
	} `json:"spec"`
	Status struct {
		ContainerStatuses          json.RawMessage `json:"containerStatuses"`
		InitContainerStatuses      json.RawMessage `json:"initContainerStatuses"`
		EphemeralContainerStatuses json.RawMessage `json:"ephemeralContainerStatuses"`
		NodeInfo                   struct {
			BootID string `json:"bootID"`
		} `json:"nodeInfo"`
	} `json:"status"`
}
type listPage struct {
	tlsValidUntil time.Time // Derived from the HTTP response, never from JSON.
	APIVersion    string    `json:"apiVersion"`
	Kind          string    `json:"kind"`
	Metadata      struct {
		ResourceVersion string `json:"resourceVersion"`
		Continue        string `json:"continue"`
	} `json:"metadata"`
	Items *pageItems `json:"items"`
}

// Bound row allocation before decoding each element, including when a server
// ignores the requested limit. The enclosing HTTP response is also byte-bounded.
type pageItems []object

func (items *pageItems) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	opening, err := dec.Token()
	if err != nil || opening != json.Delim('[') {
		return ErrProtocol
	}
	rows := make(pageItems, 0, pageSize)
	for dec.More() {
		if len(rows) == pageSize {
			return ErrLimit
		}
		var row object
		if err := dec.Decode(&row); err != nil {
			return ErrProtocol
		}
		rows = append(rows, row)
	}
	closing, err := dec.Token()
	if err != nil || closing != json.Delim(']') {
		return ErrProtocol
	}
	*items = rows
	return nil
}

type event struct {
	Type   string          `json:"type"`
	Object json.RawMessage `json:"object"`
}

func (c *Collector) row(obj object) (Row, error) {
	// A Kubernetes LIST item or WATCH object can omit TypeMeta because the
	// endpoint already binds the resource. Do not accept conflicting TypeMeta.
	if (obj.APIVersion != "" && obj.APIVersion != "v1") ||
		(obj.Kind != "" && obj.Kind != c.objectKind) ||
		obj.Metadata.Namespace != c.namespace || !validToken(obj.Metadata.Name, identityBytes) ||
		!validToken(obj.Metadata.UID, identityBytes) {
		return Row{}, ErrProtocol
	}
	row := Row{Name: obj.Metadata.Name, UID: obj.Metadata.UID, Namespace: c.namespace}
	row.Deleting = obj.Metadata.DeletionTimestamp != nil
	switch c.objectKind {
	case "Pod":
		row.ObservationLabel = obj.Metadata.Labels["vetomesh-observe"]
		if c.workerObservation {
			row.WorkerReservationLabel = obj.Metadata.Labels[WorkerPodLabel]
		}
		row.NodeName = obj.Spec.NodeName
		if row.NodeName != "" && !validToken(row.NodeName, identityBytes) {
			return Row{}, ErrProtocol
		}
	case "Node":
		row.HostnameLabel = obj.Metadata.Labels["kubernetes.io/hostname"]
		if c.workerObservation {
			row.WorkerReservationLabel = obj.Metadata.Labels[WorkerNodeLabel]
		}
		row.BootID = obj.Status.NodeInfo.BootID
		if row.BootID != "" && !validToken(row.BootID, identityBytes) {
			return Row{}, ErrProtocol
		}
	}
	return row, nil
}

func (c *Collector) send(ctx context.Context, query url.Values) (*http.Response, error) {
	endpoint := c.endpoint
	endpoint.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, ErrConfiguration
	}
	req.Header.Set("Accept", "application/json")
	res, err := c.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrTransport
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		return nil, &StatusError{Code: res.StatusCode}
	}
	return res, nil
}

func (c *Collector) getPage(parent context.Context, token string) (listPage, error) {
	ctx, cancel := context.WithTimeout(parent, pageTimeout)
	defer cancel()
	query := url.Values{"limit": {"128"}}
	if token != "" {
		query.Set("continue", token)
	}
	res, err := c.send(ctx, query)
	if err != nil {
		return listPage{}, err
	}
	defer res.Body.Close()
	buf, err := io.ReadAll(io.LimitReader(res.Body, listBytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return listPage{}, ctx.Err()
		}
		return listPage{}, ErrTransport
	}
	if len(buf) > listBytes {
		return listPage{}, ErrLimit
	}
	if ctx.Err() != nil {
		return listPage{}, ctx.Err()
	}
	var page listPage
	if err := json.Unmarshal(buf, &page); err != nil {
		if errors.Is(err, ErrLimit) {
			return listPage{}, ErrLimit
		}
		return listPage{}, ErrProtocol
	}
	if page.APIVersion != "v1" || page.Kind != c.objectKind+"List" || page.Items == nil {
		return listPage{}, ErrProtocol
	}
	page.tlsValidUntil = verifiedTLSUntil(res.TLS)
	return page, nil
}

// Keep a conservative bound from every certificate in the transport's
// verified paths. Missing verification is represented by the zero time.
func verifiedTLSUntil(state *tls.ConnectionState) time.Time {
	if state == nil || !state.HandshakeComplete || len(state.VerifiedChains) == 0 ||
		len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil {
		return time.Time{}
	}
	var until time.Time
	for _, chain := range state.VerifiedChains {
		if len(chain) == 0 || chain[0] == nil || !chain[0].Equal(state.PeerCertificates[0]) {
			return time.Time{}
		}
		for _, cert := range chain {
			if cert == nil || cert.NotAfter.IsZero() {
				return time.Time{}
			}
			if until.IsZero() || cert.NotAfter.Before(until) {
				until = cert.NotAfter
			}
		}
	}
	return until
}

func (c *Collector) begin() (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.published != nil {
		c.published.live = false
	}
	if c.generation == math.MaxUint64 {
		return 0, ErrLimit
	}
	c.generation++
	return c.generation, nil
}

func (c *Collector) list(ctx context.Context) (*publication, error) {
	fetches := 0
	for range maxAttempts {
		id, err := c.begin()
		if err != nil {
			return nil, err
		}
		candidate := &publication{generation: id, startedAt: time.Now(), rows: make(map[string]Row)}
		if c.objectKind == "Pod" {
			candidate.listedPodSlots = make(map[string][]podSlot)
		}
		slotCount := 0
		seen := make(map[string]struct{})
		uids := make(map[string]struct{})
		token := ""
		for {
			if fetches == maxPages {
				return nil, ErrLimit
			}
			fetches++
			page, err := c.getPage(ctx, token)
			if errors.Is(err, ErrExpired) {
				break
			}
			if err != nil {
				return nil, err
			}
			// A zero bound on any contributing response stays zero throughout
			// this attempt, even if later requests use a verified channel.
			if token == "" || page.tlsValidUntil.Before(candidate.tlsValidUntil) {
				candidate.tlsValidUntil = page.tlsValidUntil
			}
			rv := page.Metadata.ResourceVersion
			if rv == "0" || !validToken(rv, opaqueBytes) ||
				(candidate.resourceVersion != "" && candidate.resourceVersion != rv) {
				return nil, ErrProtocol
			}
			candidate.resourceVersion = rv
			if len(*page.Items) > pageSize || len(*page.Items) > maxRows-len(candidate.rows) {
				return nil, ErrLimit
			}
			for _, item := range *page.Items {
				row, err := c.row(item)
				if err != nil {
					return nil, err
				}
				if _, exists := candidate.rows[row.Name]; exists {
					return nil, ErrProtocol
				}
				if _, duplicate := uids[row.UID]; duplicate {
					return nil, ErrProtocol
				}
				uids[row.UID] = struct{}{}
				if candidate.listedPodSlots != nil {
					slots, err := item.declaredPodSlots()
					if err != nil {
						return nil, err
					}
					if len(slots) > maxListedSlots-slotCount {
						return nil, ErrLimit
					}
					slotCount += len(slots)
					candidate.listedPodSlots[row.UID] = slots
				}
				candidate.rows[row.Name] = row
			}
			token = page.Metadata.Continue
			if token == "" {
				candidate.completedAt = time.Now()
				candidate.listedRows = maps.Clone(candidate.rows)
				candidate.listDigest = candidate.originalDigest(c.objectKind)
				return candidate, nil
			}
			if !validToken(token, opaqueBytes) {
				return nil, ErrProtocol
			}
			if _, duplicate := seen[token]; duplicate {
				return nil, ErrProtocol
			}
			seen[token] = struct{}{}
		}
	}
	return nil, ErrExpired
}

// RunOnce assembles one bounded complete LIST and WATCHes its exact version.
// The caller supervises retries and applies backoff. Every cycle starts a full
// LIST, including after HTTP or streamed 410, EOF, deadline, and cancellation.
// Errors leave the previous publication (if any) available but stale.
func (c *Collector) RunOnce(ctx context.Context) error {
	if !c.runMu.TryLock() {
		return ErrBusy
	}
	defer c.runMu.Unlock()
	c.mu.Lock()
	if c.published != nil {
		c.published.live = false
	}
	c.mu.Unlock()

	bootstrapDeadline := time.Now().Add(bootstrapTimeout)
	bootstrap, endBootstrap := context.WithDeadline(ctx, bootstrapDeadline)
	defer endBootstrap()
	p, err := c.list(bootstrap)
	if err != nil {
		return err
	}

	// The WATCH request and its response body must share a context. Bound the
	// handshake by the remaining bootstrap budget; disarm that timer only on
	// successful acceptance, then apply a new bounded WATCH lifetime.
	watch, stopWatch := context.WithCancel(ctx)
	defer stopWatch()
	remaining := time.Until(bootstrapDeadline)
	if remaining <= 0 {
		return context.DeadlineExceeded
	}
	handshake := time.AfterFunc(remaining, stopWatch)
	defer handshake.Stop()
	res, err := c.send(watch, url.Values{
		"watch": {"true"}, "timeoutSeconds": {"15"}, "allowWatchBookmarks": {"true"},
		"resourceVersion": {p.resourceVersion},
	})
	if err != nil {
		if ctx.Err() == nil && !time.Now().Before(bootstrapDeadline) {
			return context.DeadlineExceeded
		}
		return err
	}
	defer res.Body.Close()
	if !handshake.Stop() || !time.Now().Before(bootstrapDeadline) {
		return context.DeadlineExceeded
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	p.deadline = time.Now().Add(watchTimeout)
	if until := verifiedTLSUntil(res.TLS); until.Before(p.tlsValidUntil) {
		p.tlsValidUntil = until
	}
	watchTimer := time.AfterFunc(time.Until(p.deadline), stopWatch)
	defer watchTimer.Stop()
	c.mu.Lock()
	p.live = true
	c.published = p
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		p.live = false
		c.mu.Unlock()
	}()
	err = c.consume(watch, p, res.Body)
	if ctx.Err() == nil && !time.Now().Before(p.deadline) {
		return context.DeadlineExceeded
	}
	return err
}

func (c *Collector) consume(ctx context.Context, p *publication, body io.Reader) error {
	total := &io.LimitedReader{R: body, N: watchBytes + 1}
	reader := bufio.NewReaderSize(total, eventBytes)
	for {
		line, err := reader.ReadSlice('\n')
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !time.Now().Before(p.deadline) {
			return context.DeadlineExceeded
		}
		if total.N == 0 || errors.Is(err, bufio.ErrBufferFull) {
			return ErrLimit
		}
		if errors.Is(err, io.EOF) {
			if len(line) != 0 {
				return ErrProtocol
			}
			return ErrWatchClosed
		}
		if err != nil {
			return ErrTransport
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var event event
		if json.Unmarshal(line, &event) != nil {
			return ErrProtocol
		}
		if err := c.apply(p, event); err != nil {
			return err
		}
	}
}

func (c *Collector) apply(p *publication, event event) error {
	switch event.Type {
	case "BOOKMARK":
		return nil // No coverage, timestamp, or continuity assertion is refreshed.
	case "ERROR":
		var status struct {
			Code int `json:"code"`
		}
		if json.Unmarshal(event.Object, &status) != nil {
			return ErrProtocol
		}
		return &StatusError{Code: status.Code}
	case "ADDED", "MODIFIED", "DELETED":
		var obj object
		if json.Unmarshal(event.Object, &obj) != nil {
			return ErrProtocol
		}
		row, err := c.row(obj)
		if err != nil {
			return err
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		// A later event prevents corroboration against this original LIST.
		// It still updates the diagnostic WATCH view below as before.
		p.watchChanged = true
		existing, exists := p.rows[row.Name]
		if event.Type == "DELETED" {
			if exists && row.UID == existing.UID {
				delete(p.rows, row.Name)
			}
			return nil
		}
		if !exists && len(p.rows) == maxRows {
			return ErrLimit
		}
		p.rows[row.Name] = row
		return nil
	default:
		return ErrProtocol
	}
}
