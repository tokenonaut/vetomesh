package observation

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func hash(n byte) digest { return digest{n} }

func fixture(t *testing.T) (*store, *time.Time, config, [slotCount]vector) {
	t.Helper()
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	c := config{
		intent: intent{revision: 1, digest: hash(1)}, trustRevision: 1, dependencyUntil: now.Add(50 * time.Second),
		sources: [slotCount]binding{
			{kind: pods, source: "pods", tenant: "tenant", cluster: "cluster", enrollment: "api-enrollment", principal: "reader", endpoint: "api", namespace: "lab", selector: "owned=true", epoch: 1},
			{kind: nodes, source: "nodes", tenant: "tenant", cluster: "cluster", enrollment: "api-enrollment", principal: "reader", endpoint: "api", epoch: 1},
			{kind: runtime, source: "runtime", tenant: "tenant", cluster: "cluster", enrollment: "runtime-enrollment", principal: "observer", endpoint: "runtime", namespace: "lab", epoch: 1},
		},
	}
	s, err := newStore(c, func() time.Time { return now }, time.Minute, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var values [slotCount]vector
	for i, b := range c.sources {
		values[i] = vector{source: b, intent: c.intent, trustRevision: c.trustRevision, generation: 1,
			digest: hash(byte(i + 2)), window: window{startedAt: now.Add(-3 * time.Second), observedAt: now.Add(-time.Second), expiresAt: now.Add(40 * time.Second)}}
	}
	values[pods].resourceVersion = "same-opaque"
	values[nodes].resourceVersion = "same-opaque"
	return s, &now, c, values
}

func begin(t *testing.T, s *store) attempt {
	t.Helper()
	a, err := s.start()
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func stage(t *testing.T, s *store, a attempt, values [slotCount]vector) *candidate {
	t.Helper()
	for _, v := range values {
		if err := s.observe(a, v); err != nil {
			t.Fatal(err)
		}
	}
	prepared, err := s.prepare(a)
	if err != nil {
		t.Fatal(err)
	}
	return prepared
}

func TestIndependentVectorsPublishOnceAndReplayDoesNotRenew(t *testing.T) {
	s, now, _, values := fixture(t)
	initial, err := s.publish(stage(t, s, begin(t, s), values))
	if err != nil || initial.revision != 1 || !initial.validUntil.Equal(now.Add(40*time.Second)) {
		t.Fatalf("first publication: %+v %v", initial, err)
	}
	*now = now.Add(time.Second)
	replay, err := s.publish(stage(t, s, begin(t, s), values))
	if err != nil || replay != initial {
		t.Fatalf("replay changed provenance: %+v %v", replay, err)
	}
	if got, ok := s.current(); !ok || got != initial {
		t.Fatalf("wrong current result: %+v", got)
	}
}

func TestScopeAndEqualGenerationConflictsLeaveHistoricalResult(t *testing.T) {
	for _, tc := range []struct {
		name     string
		change   func(*vector)
		expected error
	}{
		{"peer", func(v *vector) { v.source.principal = "wrong" }, errScope},
		{"endpoint", func(v *vector) { v.source.endpoint = "wrong" }, errScope},
		{"cluster", func(v *vector) { v.source.cluster = "wrong" }, errScope},
		{"tenant", func(v *vector) { v.source.tenant = "wrong" }, errScope},
		{"source enrollment", func(v *vector) { v.source.enrollment = "wrong" }, errScope},
		{"kind", func(v *vector) { v.source.kind = nodes }, errScope},
		{"scope", func(v *vector) { v.source.namespace = "wrong" }, errScope},
		{"selector narrowing", func(v *vector) { v.source.selector = "owned=true,extra=true" }, errScope},
		{"intent", func(v *vector) { v.intent.digest = hash(100) }, errScope},
		{"digest", func(v *vector) { v.digest = hash(100) }, errConflict},
		{"expiry renewal", func(v *vector) { v.window.expiresAt = v.window.expiresAt.Add(time.Second) }, errConflict},
		{"opaque version mutation", func(v *vector) { v.resourceVersion = "other-opaque" }, errConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _, values := fixture(t)
			original, err := s.publish(stage(t, s, begin(t, s), values))
			if err != nil {
				t.Fatal(err)
			}
			changed := values[pods]
			tc.change(&changed)
			if err := s.observe(begin(t, s), changed); !errors.Is(err, tc.expected) {
				t.Fatalf("got %v; want %v", err, tc.expected)
			}
			if now, ok := s.current(); ok || now != (publication{}) || s.history() != original {
				t.Fatal("failed refresh changed prior provenance or kept it current")
			}
			if _, err := s.publish(stage(t, s, begin(t, s), values)); !errors.Is(err, errHistorical) {
				t.Fatalf("exact replay restored history: %v", err)
			}
		})
	}
}

func TestAuthoritySeamsRejectForeignOrReconstructedTokens(t *testing.T) {
	s, _, _, values := fixture(t)
	other, _, _, _ := fixture(t)
	a := begin(t, s)
	if err := other.observe(a, values[pods]); !errors.Is(err, errCAS) {
		t.Fatalf("foreign attempt: %v", err)
	}
	if err := s.observe(attempt{}, values[pods]); !errors.Is(err, errCAS) {
		t.Fatalf("zero attempt: %v", err)
	}
	token := stage(t, s, a, values)
	for _, forged := range []*candidate{nil, {}, {owner: s}} {
		if _, err := s.publish(forged); !errors.Is(err, errCAS) {
			t.Fatalf("unissued candidate: %v", err)
		}
	}
	if _, err := other.publish(token); !errors.Is(err, errCAS) {
		t.Fatalf("foreign candidate: %v", err)
	}
	if _, err := s.publish(token); err != nil {
		t.Fatal(err)
	}
	if _, err := s.publish(token); !errors.Is(err, errCAS) {
		t.Fatalf("reused token: %v", err)
	}
}

func TestCommitRejectsSupersededSourceAndConcurrentAttempt(t *testing.T) {
	s, _, _, values := fixture(t)
	a := begin(t, s)
	first := stage(t, s, a, values)
	values[pods].generation++
	values[pods].digest = hash(21)
	if err := s.observe(a, values[pods]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.publish(first); !errors.Is(err, errCAS) {
		t.Fatalf("superseded vector published: %v", err)
	}
	aCandidate, err := s.prepare(a)
	if err != nil {
		t.Fatal(err)
	}
	b := begin(t, s)
	values[nodes].generation++
	values[nodes].digest = hash(22)
	values[nodes].resourceVersion = "independent-lower-looking-rv"
	winner, err := s.publish(stage(t, s, b, values))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.publish(aCandidate); !errors.Is(err, errCAS) {
		t.Fatalf("older attempt won: %v", err)
	}
	if err := s.fail(a); !errors.Is(err, errCAS) {
		t.Fatalf("older failure marked winner historical: %v", err)
	}
	if got, ok := s.current(); !ok || got != winner {
		t.Fatal("winner lost")
	}
}

func TestIntentEpochAndTrustReconfiguration(t *testing.T) {
	s, _, c, values := fixture(t)
	a := begin(t, s)
	// Node had progressed past generation one before the authorized epoch reset.
	values[nodes].generation = 31
	first := stage(t, s, a, values)
	if _, err := s.publish(first); err != nil {
		t.Fatal(err)
	}

	oldCandidate := stage(t, s, begin(t, s), values)
	next := c
	next.intent = intent{revision: 2, digest: hash(77)}
	next.trustRevision = 2
	next.sources[nodes].epoch = 2
	if err := s.configure(next); err != nil {
		t.Fatal(err)
	}
	if _, err := s.publish(oldCandidate); !errors.Is(err, errCAS) {
		t.Fatalf("old epoch published: %v", err)
	}
	if err := s.configure(c); !errors.Is(err, errStale) {
		t.Fatalf("regressive configuration: %v", err)
	}
	invalid := next
	invalid.sources[nodes].principal = "new-principal"
	invalid.trustRevision++
	if err := s.configure(invalid); !errors.Is(err, errConflict) {
		t.Fatalf("changed enrollment without epoch: %v", err)
	}
	if err := s.observe(begin(t, s), values[nodes]); !errors.Is(err, errStale) {
		t.Fatalf("old enrolled epoch: %v", err)
	}

	for i := range values {
		values[i].source = next.sources[i]
		values[i].intent = next.intent
		values[i].trustRevision = next.trustRevision
		values[i].generation++
		values[i].window.startedAt = values[i].window.startedAt.Add(time.Nanosecond)
		values[i].window.observedAt = values[i].window.observedAt.Add(time.Nanosecond)
	}
	values[nodes].generation = 1
	newPub, err := s.publish(stage(t, s, begin(t, s), values))
	if err != nil || newPub.revision != 2 || newPub.vectors[nodes].generation != 1 {
		t.Fatalf("explicit new epoch did not publish: %+v %v", newPub, err)
	}
	stale := values[pods]
	stale.generation--
	if err := s.observe(begin(t, s), stale); !errors.Is(err, errStale) {
		t.Fatalf("prior generation in current epoch not rejected: %v", err)
	}
}

func TestNoPartialPublicationAndImmutableViews(t *testing.T) {
	s, _, _, values := fixture(t)
	original, err := s.publish(stage(t, s, begin(t, s), values))
	if err != nil {
		t.Fatal(err)
	}
	a := begin(t, s)
	values[pods].generation++
	values[pods].digest = hash(29)
	if err := s.observe(a, values[pods]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.prepare(a); !errors.Is(err, errIncomplete) {
		t.Fatalf("partial vector prepared: %v", err)
	}
	if _, ok := s.current(); ok || s.history() != original {
		t.Fatal("partial refresh changed history or left current data")
	}
	next, err := s.publish(stage(t, s, begin(t, s), values))
	if err != nil {
		t.Fatal(err)
	}
	next.vectors[pods].window.expiresAt = time.Time{}
	next.config.sources[pods].principal = "modified"
	values[pods].digest = hash(99)
	h := s.history()
	if h.vectors[pods].digest == values[pods].digest || h.vectors[pods].window.expiresAt.IsZero() ||
		h.config.sources[pods].principal == next.config.sources[pods].principal {
		t.Fatal("mutable input or output changed stored facts")
	}
	a = begin(t, s)
	if err := s.fail(a); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.current(); ok || s.history() != h {
		t.Fatal("failed refresh did not retain only historical facts")
	}
}

func TestMalformedFutureAndSkewedSourceTime(t *testing.T) {
	t.Run("future", func(t *testing.T) {
		s, now, _, values := fixture(t)
		v := values[pods]
		v.window.observedAt = now.Add(time.Nanosecond)
		if err := s.observe(begin(t, s), v); !errors.Is(err, errTime) {
			t.Fatalf("future: %v", err)
		}
	})
	t.Run("expired", func(t *testing.T) {
		s, now, _, values := fixture(t)
		v := values[pods]
		v.window.expiresAt = *now
		if err := s.observe(begin(t, s), v); !errors.Is(err, errTime) {
			t.Fatalf("exact expiry: %v", err)
		}
	})
	t.Run("observation age", func(t *testing.T) {
		s, now, _, values := fixture(t)
		v := values[pods]
		v.window.startedAt = now.Add(-65 * time.Second)
		v.window.observedAt = now.Add(-60 * time.Second)
		if err := s.observe(begin(t, s), v); !errors.Is(err, errTime) {
			t.Fatalf("maximum age expiry: %v", err)
		}
	})
	t.Run("malformed window", func(t *testing.T) {
		s, now, _, values := fixture(t)
		v := values[pods]
		v.window.startedAt = *now
		if err := s.observe(begin(t, s), v); !errors.Is(err, errTime) {
			t.Fatalf("inverted window: %v", err)
		}
	})
	t.Run("skew", func(t *testing.T) {
		s, now, _, values := fixture(t)
		values[nodes].window.startedAt = now.Add(-8 * time.Second)
		values[nodes].window.observedAt = now.Add(-7 * time.Second)
		a := begin(t, s)
		for _, v := range values {
			if err := s.observe(a, v); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := s.prepare(a); !errors.Is(err, errTime) {
			t.Fatalf("skew: %v", err)
		}
	})
}

func TestClockAndPublicationAreRecheckedAtExpiry(t *testing.T) {
	t.Run("publication equality boundary", func(t *testing.T) {
		s, now, _, values := fixture(t)
		c := stage(t, s, begin(t, s), values)
		*now = values[pods].window.expiresAt
		if _, err := s.publish(c); !errors.Is(err, errTime) {
			t.Fatalf("expired candidate: %v", err)
		}
		if h := s.history(); h != (publication{}) {
			t.Fatal("expired candidate leaked into history")
		}
	})
	t.Run("read expiry and rollback", func(t *testing.T) {
		s, now, _, values := fixture(t)
		initial, err := s.publish(stage(t, s, begin(t, s), values))
		if err != nil {
			t.Fatal(err)
		}
		*now = initial.validUntil
		if _, ok := s.current(); ok {
			t.Fatal("exact expiry remained current")
		}
		*now = initial.validUntil.Add(-time.Second)
		if _, ok := s.current(); ok {
			t.Fatal("clock rollback restored history")
		}
		if err := s.observe(begin(t, s), values[pods]); !errors.Is(err, errClock) {
			t.Fatalf("clock rollback did not fail closed: %v", err)
		}
		if s.history() != initial {
			t.Fatal("clock rollback rewrote history")
		}
	})
	t.Run("prior dependency bound", func(t *testing.T) {
		s, now, c, values := fixture(t)
		c.trustRevision++
		c.dependencyUntil = now.Add(time.Second)
		if err := s.configure(c); err != nil {
			t.Fatal(err)
		}
		for i := range values {
			values[i].trustRevision = c.trustRevision
		}
		out, err := s.publish(stage(t, s, begin(t, s), values))
		if err != nil || !out.validUntil.Equal(c.dependencyUntil) {
			t.Fatalf("independent dependency expiry ignored: %+v %v", out, err)
		}
	})
}

func TestEmptyNodeSelectorAndDistinctRuntimeEnrollmentRequired(t *testing.T) {
	_, now, c, _ := fixture(t)
	clock := func() time.Time { return *now }
	narrowed := c
	narrowed.sources[nodes].selector = "unrelated=true"
	if _, err := newStore(narrowed, clock, time.Minute, time.Second); !errors.Is(err, errInvalid) {
		t.Fatalf("filtered Node source accepted: %v", err)
	}
	same := c
	same.sources[runtime].enrollment = c.sources[nodes].enrollment
	if _, err := newStore(same, clock, time.Minute, time.Second); !errors.Is(err, errInvalid) {
		t.Fatalf("Kubernetes enrollment treated as runtime authority: %v", err)
	}
}

func TestHigherGenerationCannotRelabelUnchangedObservation(t *testing.T) {
	s, _, _, values := fixture(t)
	original, err := s.publish(stage(t, s, begin(t, s), values))
	if err != nil {
		t.Fatal(err)
	}
	bumped := values[pods]
	bumped.generation++
	bumped.resourceVersion = "a-new-opaque-version"
	bumped.window.expiresAt = bumped.window.expiresAt.Add(time.Second)
	if err := s.observe(begin(t, s), bumped); !errors.Is(err, errStale) {
		t.Fatalf("generation/version or deadline change renewed same evidence: %v", err)
	}
	if s.history() != original {
		t.Fatal("relabeled source changed historical facts")
	}
	if _, ok := s.current(); ok {
		t.Fatal("relabeled source remained current after failed refresh")
	}
	changed := bumped
	changed.digest = hash(99)
	if err := s.observe(begin(t, s), changed); !errors.Is(err, errStale) {
		t.Fatalf("changed content at the same sample time extended its window: %v", err)
	}
	bumped.window.observedAt = bumped.window.observedAt.Add(time.Nanosecond)
	if err := s.observe(begin(t, s), bumped); !errors.Is(err, errStale) {
		t.Fatalf("same digest with nudged finish refreshed the same acquisition: %v", err)
	}
	changed.window.observedAt = bumped.window.observedAt
	if err := s.observe(begin(t, s), changed); !errors.Is(err, errStale) {
		t.Fatalf("changed digest with nudged finish refreshed the same acquisition: %v", err)
	}
	// Both original timestamps must advance to model a new acquisition.
	bumped.window.startedAt = bumped.window.startedAt.Add(time.Nanosecond)
	values[pods] = bumped
	newer, err := s.publish(stage(t, s, begin(t, s), values))
	if err != nil || newer.revision != 2 || !newer.validUntil.Equal(original.validUntil) {
		t.Fatalf("new observation exceeded original contributing-source bound: %+v %v", newer, err)
	}
}

func TestConcurrentPublicationHasOneWinner(t *testing.T) {
	s, _, _, values := fixture(t)
	token := stage(t, s, begin(t, s), values)
	var wg sync.WaitGroup
	outcome := make(chan error, 2)
	for range 2 {
		wg.Go(func() {
			result, err := s.publish(token)
			if err == nil && result.revision != 1 {
				t.Errorf("wrong publication revision: %d", result.revision)
			}
			outcome <- err
		})
	}
	wg.Wait()
	close(outcome)
	success, lost := 0, 0
	for err := range outcome {
		switch {
		case err == nil:
			success++
		case errors.Is(err, errCAS):
			lost++
		default:
			t.Errorf("unexpected publication outcome: %v", err)
		}
	}
	if success != 1 || lost != 1 {
		t.Fatalf("%d successful, %d lost", success, lost)
	}
}

func TestOriginalObservationStartBoundsFreshnessAndSkew(t *testing.T) {
	t.Run("old start with recent finish", func(t *testing.T) {
		_, now, config, values := fixture(t)
		s, err := newStore(config, func() time.Time { return *now }, time.Second, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		for i := range values {
			values[i].window.startedAt = now.Add(-time.Millisecond)
			values[i].window.observedAt = *now
		}
		values[pods].window.startedAt = now.Add(-24 * time.Hour)
		a := begin(t, s)
		if err := s.observe(a, values[nodes]); err != nil {
			t.Fatal(err)
		}
		if err := s.observe(a, values[runtime]); err != nil {
			t.Fatal(err)
		}
		if err := s.observe(a, values[pods]); !errors.Is(err, errTime) {
			t.Fatalf("recent LIST finish hid a stale original start: %v", err)
		}
		if _, ok := s.current(); ok {
			t.Fatal("stale source produced a current publication")
		}
	})
	t.Run("skew covers earliest start through latest finish", func(t *testing.T) {
		s, now, _, values := fixture(t)
		values[pods].window.startedAt = now.Add(-7 * time.Second)
		a := begin(t, s)
		for _, v := range values {
			if err := s.observe(a, v); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := s.prepare(a); !errors.Is(err, errTime) {
			t.Fatalf("matching finish times hid excess original source skew: %v", err)
		}
	})
}
