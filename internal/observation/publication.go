// Package observation publishes local, point-in-time observations.
// Intake and publication are private. Public preflight remains separate.
package observation

import (
	"errors"
	"math"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	errInvalid    = errors.New("invalid publication input")
	errScope      = errors.New("observation does not match enrolled slot and intent")
	errConflict   = errors.New("equal revision has different provenance")
	errStale      = errors.New("stale observation or epoch")
	errTime       = errors.New("invalid, expired, or skewed source time")
	errClock      = errors.New("trusted clock unavailable or moved backward")
	errCAS        = errors.New("publication no longer matches current attempt")
	errIncomplete = errors.New("required observation missing")
	errHistorical = errors.New("exact replay cannot restore historical publication")
)

type digest [32]byte

type slot uint8

const (
	pods slot = iota
	nodes
	runtime
	slotCount
)

type intent struct {
	revision uint64
	digest   digest
}

type binding struct {
	kind                                                     slot
	source, tenant, cluster, enrollment, principal, endpoint string
	namespace, selector                                      string
	epoch                                                    uint64
}

type config struct {
	intent intent
	// Changing trust or an independent validity bound requires a new revision.
	trustRevision   uint64
	dependencyUntil time.Time
	sources         [slotCount]binding
}

type window struct {
	startedAt, observedAt, expiresAt time.Time
}

// vector is a value-only description of a prepared observation. The digest
// identifies canonical immutable content; this core neither ingests that
// content nor establishes the truth of the description.
type vector struct {
	source                    binding
	intent                    intent
	trustRevision, generation uint64
	digest                    digest
	window                    window
	resourceVersion           string
}

type publication struct {
	owner                                *store
	revision                             uint64
	config                               config
	vectors                              [slotCount]vector
	target                               runtimeFrameClaim
	evaluatedAt, publishedAt, validUntil time.Time
}

type attempt struct {
	owner    *store
	sequence uint64
}

// A candidate is only an identity token. Its immutable evaluation stays in
// the issuing store, so a caller cannot change the evaluated input vector.
type candidate struct{ owner *store }

type evaluation struct {
	token                   *candidate
	guard                   *bindingGuard
	attempt                 attempt
	previousRevision        uint64
	config                  config
	vectors                 [slotCount]vector
	evaluatedAt, validUntil time.Time
	elapsedUntil            time.Time
}

type store struct {
	mu              sync.Mutex
	config          config
	clock           func() (time.Time, time.Time)
	maxAge, maxSkew time.Duration
	lastTime        time.Time
	lastElapsed     time.Time
	configUntil     time.Time
	tipElapsed      [slotCount]window
	currentUntil    time.Time
	clockFailed     bool

	sequence, active uint64
	seen             [slotCount]bool
	tips             [slotCount]vector
	ready            *evaluation
	historical       publication
	currentGuard     *bindingGuard
	live             bool
}

func newStore(c config, clock func() time.Time, maxAge, maxSkew time.Duration) (*store, error) {
	return newSourceStore(c, clock, maxAge, maxSkew, slotCount)
}

func newSourceStore(c config, clock func() time.Time, maxAge, maxSkew time.Duration, count slot) (*store, error) {
	c.dependencyUntil = wall(c.dependencyUntil)
	if !c.validSources(count) || clock == nil || maxAge <= 0 || maxSkew < 0 || maxSkew > maxAge {
		return nil, errInvalid
	}
	s := &store{config: c, maxAge: maxAge, maxSkew: maxSkew, clock: func() (time.Time, time.Time) {
		now := clock()
		return wall(now), now // Preserve the local monotonic reading.
	}}
	if _, err := s.sampleTime(); err != nil {
		return nil, err
	}
	s.configUntil = s.elapsedDeadline(c.dependencyUntil)
	return s, nil
}

func wall(t time.Time) time.Time { return t.Round(0).UTC() }

func bounded(s string, max int, spaces bool) bool {
	return s != "" && len(s) <= max && utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || !spaces && unicode.IsSpace(r)
	})
}

func namespace(s string) bool {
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

func (c config) valid() bool {
	return c.validSources(slotCount)
}

func (c config) validSources(count slot) bool {
	if (count != kubernetesSlotCount && count != slotCount) || c.intent.revision == 0 ||
		c.intent.digest == (digest{}) || c.trustRevision == 0 || c.dependencyUntil.IsZero() {
		return false
	}
	for i, b := range c.sources[:count] {
		if b.kind != slot(i) || b.epoch == 0 || (b.selector != "" && !bounded(b.selector, 1024, true)) ||
			b.tenant != c.sources[pods].tenant || b.cluster != c.sources[pods].cluster {
			return false
		}
		for _, id := range []string{b.source, b.tenant, b.cluster, b.enrollment, b.principal, b.endpoint} {
			if !bounded(id, 256, false) {
				return false
			}
		}
		for _, other := range c.sources[:i] {
			if other.source == b.source {
				return false
			}
		}
	}
	if !namespace(c.sources[pods].namespace) || c.sources[nodes].namespace != "" || c.sources[nodes].selector != "" {
		return false
	}
	if count == kubernetesSlotCount {
		return c.sources[runtime] == (binding{})
	}
	return c.sources[runtime].namespace == c.sources[pods].namespace &&
		c.sources[runtime].enrollment != c.sources[pods].enrollment &&
		c.sources[runtime].enrollment != c.sources[nodes].enrollment
}

// configure is an explicit trusted transition. Numeric epochs are locally
// installed watermarks, never extracted from Kubernetes resource versions.
func (s *store) configure(next config) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next.dependencyUntil = wall(next.dependencyUntil)
	if !next.valid() {
		return errInvalid
	}
	prior := s.config
	if next.intent.revision < prior.intent.revision || next.trustRevision < prior.trustRevision {
		return errStale
	}
	if next.intent.revision == prior.intent.revision && next.intent != prior.intent ||
		next.trustRevision == prior.trustRevision &&
			(next.sources != prior.sources || next.dependencyUntil != prior.dependencyUntil) {
		return errConflict
	}
	for i, b := range next.sources {
		p := prior.sources[i]
		if b.epoch < p.epoch {
			return errStale
		}
		if b.epoch == p.epoch && b != p {
			return errConflict
		}
	}
	if next == prior {
		return nil
	}
	if _, err := s.sampleTime(); err != nil {
		return err
	}
	configUntil := s.elapsedDeadline(next.dependencyUntil)
	if next.dependencyUntil == prior.dependencyUntil {
		configUntil = earlier(configUntil, s.configUntil)
	}
	s.configUntil = configUntil
	for i, b := range next.sources {
		if b.epoch != prior.sources[i].epoch {
			s.tips[i] = vector{}
		}
	}
	s.config = next
	s.invalidate()
	return nil
}

func (s *store) invalidate() { s.active = 0; s.ready = nil; s.live = false }

func (s *store) sampleTime() (time.Time, error) {
	now, elapsed := s.clock()
	now = wall(now)
	if s.clockFailed || now.IsZero() || elapsed.IsZero() || now.Before(s.lastTime) || elapsed.Before(s.lastElapsed) {
		s.clockFailed = true
		s.invalidate()
		return time.Time{}, errClock
	}
	s.lastTime, s.lastElapsed = now, elapsed
	return now, nil
}

// Project a UTC cutoff at this sample onto the process elapsed clock. Keep
// the earliest projection for the lifetime of the acquisition and candidate.
func (s *store) elapsedDeadline(until time.Time) time.Time {
	return s.lastElapsed.Add(wall(until).Sub(s.lastTime))
}

func (s *store) publicationDeadline(until time.Time) time.Time {
	return s.sourceDeadline(until, slotCount)
}

func (s *store) sourceDeadline(until time.Time, count slot) time.Time {
	deadline := earlier(s.elapsedDeadline(until), s.configUntil)
	for _, source := range s.tipElapsed[:count] {
		deadline = earlier(deadline, source.expiresAt)
	}
	return deadline
}

func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func (s *store) start() (attempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sequence == math.MaxUint64 {
		s.invalidate()
		return attempt{}, errCAS
	}
	s.sequence++
	s.active = s.sequence
	s.seen = [slotCount]bool{}
	s.ready = nil
	return attempt{owner: s, sequence: s.active}, nil
}

func (s *store) isActive(a attempt) bool {
	return a.owner == s && a.sequence != 0 && a.sequence == s.active
}

// fail marks the previous facts historical, but a delayed failure cannot
// invalidate a newer attempt or publication.
func (s *store) fail(a attempt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.isActive(a) {
		return errCAS
	}
	s.invalidate()
	return nil
}

func (s *store) observe(a attempt, v vector) error {
	return s.observeFrom(a, v, time.Time{})
}

func (s *store) observeFrom(a attempt, v vector, localStart time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.isActive(a) {
		return errCAS
	}
	if err := s.observeCurrent(v, localStart); err != nil {
		s.invalidate()
		return err
	}
	return nil
}

func (s *store) observeCurrent(v vector, localStart time.Time) error {
	i := v.source.kind
	if i >= slotCount {
		return errScope
	}
	enrolled := s.config.sources[i]
	if v.source.epoch < enrolled.epoch {
		return errStale
	}
	if v.source != enrolled || v.intent != s.config.intent || v.trustRevision != s.config.trustRevision {
		return errScope
	}
	if v.generation == 0 || v.digest == (digest{}) ||
		(i == runtime && v.resourceVersion != "") ||
		(i != runtime && !bounded(v.resourceVersion, 4096, false)) {
		return errInvalid
	}
	localFinish := v.window.observedAt // Original monotonic LIST completion, when supplied.
	v.window = window{wall(v.window.startedAt), wall(v.window.observedAt), wall(v.window.expiresAt)}
	prev := s.tips[i]
	switch {
	case v.generation < prev.generation:
		return errStale
	case v.generation == prev.generation && v != prev:
		return errConflict
	case prev.generation != 0 && v.generation > prev.generation:
		// In-window content revisions keep the original bounds. A new
		// acquisition needs an advancing start as well as a new finish.
		newAcquisition := prev.window.startedAt.Before(v.window.startedAt) &&
			prev.window.observedAt.Before(v.window.observedAt)
		if !newAcquisition && (v.digest == prev.digest || v.window != prev.window) {
			return errStale
		}
	}
	now, err := s.sampleTime()
	if err != nil {
		return err
	}
	until, err := s.vectorUntil(v, now)
	if err != nil {
		return err
	}
	elapsed := window{s.elapsedDeadline(v.window.startedAt), s.elapsedDeadline(v.window.observedAt), s.elapsedDeadline(until)}
	if !localStart.IsZero() {
		elapsed.startedAt = localStart
		elapsed.observedAt = localFinish
		if i == runtime {
			elapsed.observedAt = localStart.Add(v.window.observedAt.Sub(v.window.startedAt))
		}
		elapsed.expiresAt = earlier(elapsed.expiresAt, localStart.Add(until.Sub(v.window.startedAt)))
	}
	if prev.generation != 0 && v.window == prev.window {
		prior := s.tipElapsed[i]
		elapsed.expiresAt = earlier(elapsed.expiresAt, prior.expiresAt)
		// Exact replay is the same acquisition, including its elapsed skew.
		elapsed.startedAt, elapsed.observedAt = prior.startedAt, prior.observedAt
	}
	if elapsed.observedAt.Before(elapsed.startedAt) || elapsed.observedAt.After(s.lastElapsed) || !s.lastElapsed.Before(elapsed.expiresAt) {
		return errTime
	}
	s.tipElapsed[i] = elapsed
	if s.live && v == s.historical.vectors[i] {
		s.currentUntil = earlier(s.currentUntil, elapsed.expiresAt)
	}
	if v != prev {
		s.tips[i] = v
		s.ready = nil
		s.live = false
	}
	s.seen[i] = true
	return nil
}

func (s *store) vectorUntil(v vector, now time.Time) (time.Time, error) {
	w := v.window
	if w.startedAt.IsZero() || w.observedAt.Before(w.startedAt) ||
		w.observedAt.After(now) || !w.observedAt.Before(w.expiresAt) {
		return time.Time{}, errTime
	}
	until := w.expiresAt
	// A completed enumeration can contain facts collected as early as its start.
	if ageUntil := w.startedAt.Add(s.maxAge); ageUntil.Before(until) {
		until = ageUntil
	}
	if !now.Before(until) {
		return time.Time{}, errTime
	}
	return until, nil
}

func (s *store) validity(now time.Time) (time.Time, error) {
	return s.sourceValidity(now, slotCount)
}

func (s *store) sourceValidity(now time.Time, count slot) (time.Time, error) {
	until := s.config.dependencyUntil
	first, last := s.tips[pods].window.startedAt, s.tips[pods].window.observedAt
	firstElapsed, lastElapsed := s.tipElapsed[pods].startedAt, s.tipElapsed[pods].observedAt
	for i, v := range s.tips[:count] {
		if !s.seen[i] || v.source != s.config.sources[i] ||
			v.intent != s.config.intent || v.trustRevision != s.config.trustRevision {
			return time.Time{}, errIncomplete
		}
		vUntil, err := s.vectorUntil(v, now)
		if err != nil {
			return time.Time{}, err
		}
		if vUntil.Before(until) {
			until = vUntil
		}
		if at := v.window.startedAt; at.Before(first) {
			first = at
		}
		if at := v.window.observedAt; at.After(last) {
			last = at
		}
		elapsed := s.tipElapsed[i]
		firstElapsed = earlier(firstElapsed, elapsed.startedAt)
		if elapsed.observedAt.After(lastElapsed) {
			lastElapsed = elapsed.observedAt
		}
	}
	if last.Sub(first) > s.maxSkew || lastElapsed.Sub(firstElapsed) > s.maxSkew || !now.Before(until) {
		return time.Time{}, errTime
	}
	return until, nil
}

func (s *store) prepare(a attempt) (*candidate, error) {
	return s.prepareGuarded(a, nil, peerValidity{})
}

func (s *store) prepareGuarded(a attempt, guard *bindingGuard, peer peerValidity) (*candidate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.isActive(a) {
		return nil, errCAS
	}
	now, err := s.sampleTime()
	if err != nil {
		return nil, err
	}
	until, err := s.validity(now)
	if err != nil {
		s.invalidate()
		return nil, err
	}
	if guard != nil {
		until = earlier(until, peer.utc)
	}
	elapsedUntil := s.publicationDeadline(until)
	if guard != nil {
		elapsedUntil = earlier(elapsedUntil, peer.elapsed)
	}
	if !now.Before(until) || !s.lastElapsed.Before(elapsedUntil) {
		s.invalidate()
		return nil, errTime
	}
	token := &candidate{owner: s}
	s.ready = &evaluation{token: token, guard: guard, attempt: a, previousRevision: s.historical.revision,
		config: s.config, vectors: s.tips, evaluatedAt: now, validUntil: until, elapsedUntil: elapsedUntil}
	return token, nil
}

func (s *store) publish(c *candidate) (publication, error) {
	// Acquire sources before the store mutex. Another attempt can win while
	// we take these locks; the final CAS below compares the original token.
	s.mu.Lock()
	p := s.ready
	s.mu.Unlock()
	if p == nil || c == nil || p.token != c {
		return publication{}, errCAS
	}
	if p.guard == nil {
		return s.commit(c, peerValidity{})
	}
	var result publication
	err := p.guard.withCurrent(func(peerUntil peerValidity) error {
		var err error
		result, err = s.commit(c, peerUntil)
		return err
	})
	if err != nil {
		s.mu.Lock()
		if s.ready == p {
			s.invalidate()
		}
		s.mu.Unlock()
	}
	return result, err
}

func (s *store) commit(c *candidate, peer peerValidity) (publication, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.ready
	if c == nil || c.owner != s || p == nil || p.token != c || !s.isActive(p.attempt) ||
		p.previousRevision != s.historical.revision || p.config != s.config || p.vectors != s.tips {
		return publication{}, errCAS
	}
	now, err := s.sampleTime()
	if err != nil {
		return publication{}, err
	}
	until, err := s.validity(now)
	until = earlier(until, p.validUntil)
	var target runtimeFrameClaim
	if p.guard != nil {
		until = earlier(until, peer.utc)
		target = p.guard.match.frame.claim
	}
	elapsedUntil := earlier(p.elapsedUntil, s.publicationDeadline(until))
	if p.guard != nil {
		elapsedUntil = earlier(elapsedUntil, peer.elapsed)
	}
	if err != nil || !now.Before(until) || !s.lastElapsed.Before(elapsedUntil) {
		s.invalidate()
		return publication{}, errTime
	}
	old := s.historical
	s.active = 0
	s.ready = nil
	if old.revision != 0 && old.config == p.config && old.vectors == p.vectors && old.target == target {
		if !s.live || !now.Before(old.validUntil) || !s.lastElapsed.Before(s.currentUntil) {
			s.live = false
			return publication{}, errHistorical
		}
		s.currentUntil = earlier(s.currentUntil, elapsedUntil)
		return old, nil
	}
	if old.revision == math.MaxUint64 {
		s.live = false
		return publication{}, errCAS
	}
	s.historical = publication{owner: s, revision: old.revision + 1, config: p.config, vectors: p.vectors, target: target,
		evaluatedAt: p.evaluatedAt, publishedAt: now, validUntil: until}
	s.live = true
	s.currentUntil = elapsedUntil
	s.currentGuard = p.guard
	return s.historical, nil
}

func (s *store) current() (publication, bool) {
	s.mu.Lock()
	guard := s.currentGuard
	if !s.live || guard == nil {
		defer s.mu.Unlock()
		return s.currentLocked(peerValidity{})
	}
	s.mu.Unlock()
	var result publication
	var ok bool
	err := guard.withCurrent(func(peer peerValidity) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.currentGuard != guard {
			return errCAS
		}
		result, ok = s.currentLocked(peer)
		return nil
	})
	if err != nil {
		s.mu.Lock()
		if s.currentGuard == guard {
			s.live = false
		}
		s.mu.Unlock()
	}
	return result, ok
}

func (s *store) currentLocked(peer peerValidity) (publication, bool) {
	if _, _, err := s.currentBounds(peer); err != nil {
		return publication{}, false
	}
	return s.historical, true
}

// Called with the store and any required source guards held. Project the
// remaining elapsed lifetime at the final use, after acquiring these locks.
func (s *store) currentBounds(peer peerValidity) (time.Time, time.Time, error) {
	now, err := s.sampleTime()
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	until := s.historical.validUntil
	if s.currentGuard != nil {
		until = earlier(until, peer.utc)
		s.currentUntil = earlier(s.currentUntil, peer.elapsed)
	}
	if !s.live || !now.Before(until) || !s.lastElapsed.Before(s.currentUntil) {
		s.live = false
		return time.Time{}, time.Time{}, errTime
	}
	return now, earlier(until, now.Add(s.currentUntil.Sub(s.lastElapsed))), nil
}

func (s *store) history() publication {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.historical
}
