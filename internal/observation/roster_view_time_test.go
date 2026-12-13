package observation

import (
	"errors"
	"testing"
	"time"
)

func TestElapsedDeadlineSurvivesPartialWallClockCorrection(t *testing.T) {
	for _, step := range []string{"prepare", "commit", "current after replay"} {
		t.Run(step, func(t *testing.T) {
			s, clock, _, vectors := fixture(t)
			elapsed := *clock
			s.clock = func() (time.Time, time.Time) { return *clock, elapsed }
			a := begin(t, s)
			for _, v := range vectors {
				if err := s.observe(a, v); err != nil {
					t.Fatal(err)
				}
			}
			advance := func(wallDelta, elapsedDelta time.Duration) {
				*clock = clock.Add(wallDelta)
				elapsed = elapsed.Add(elapsedDelta)
			}
			if step == "prepare" {
				advance(time.Second, 40*time.Second)
				if _, err := s.prepare(a); !errors.Is(err, errTime) {
					t.Fatalf("prepared after elapsed source deadline: %v", err)
				}
				return
			}
			token, err := s.prepare(a)
			if err != nil {
				t.Fatal(err)
			}
			if step == "commit" {
				advance(time.Second, 40*time.Second)
				if _, err := s.publish(token); !errors.Is(err, errTime) {
					t.Fatalf("published after elapsed deadline: %v", err)
				}
				return
			}
			original, err := s.publish(token)
			if err != nil {
				t.Fatal(err)
			}
			advance(time.Second, 30*time.Second)
			replay, err := s.publish(stage(t, s, begin(t, s), vectors))
			if err != nil || replay != original {
				t.Fatalf("exact replay: %v", err)
			}
			advance(time.Second, 10*time.Second)
			if _, ok := s.current(); ok || s.history() != original {
				t.Fatal("exact replay extended the elapsed deadline")
			}
		})
	}
}

func TestElapsedAcquisitionSkewCannotBeHiddenByWallCorrection(t *testing.T) {
	s, clock, _, vectors := fixture(t)
	a := begin(t, s)
	for i, v := range vectors {
		start := v.window.startedAt
		if i == int(pods) {
			// This original LIST started 10 elapsed seconds earlier than
			// the wall timestamps suggest. Its maximum age is one minute.
			start = start.Add(-10 * time.Second)
		}
		if err := s.observeFrom(a, v, start); err != nil {
			t.Fatal(err)
		}
	}
	*clock = clock.Add(time.Millisecond)
	if _, err := s.prepare(a); !errors.Is(err, errTime) {
		t.Fatalf("prepared despite elapsed inter-source skew: %v", err)
	}
}

func TestBindingPeerElapsedCutoffAtFinalStoreSample(t *testing.T) {
	for _, step := range []string{"prepare", "commit", "current", "view"} {
		t.Run(step, func(t *testing.T) {
			view, _ := RosterFixture(t)
			pub := view.guard.publisher
			frame := view.guard.match.frame
			var pending *candidate
			var err error
			if step == "commit" {
				pending, err = pub.prepare(frame)
				if err != nil {
					t.Fatal(err)
				}
			}
			utc, local := pub.store.lastTime, pub.store.lastElapsed
			peerLimit := local.Add(3 * time.Second)
			// Exact replay tightens only the TLS elapsed bound. The enrollment
			// guard succeeds before it. The store samples after lock acquisition.
			if err := pub.peer.whileCurrent(func(time.Time) error { return pub.peer.advance(frame, peerLimit) }); err != nil {
				t.Fatal(err)
			}
			pub.store.clock = func() (time.Time, time.Time) { return utc, peerLimit }
			switch step {
			case "prepare":
				_, err = pub.prepare(frame)
			case "commit":
				_, err = pub.store.publish(pending)
			case "current":
				if _, ok := pub.store.current(); ok {
					t.Fatal("returned publication after original peer elapsed cutoff")
				}
				return
			case "view":
				err = view.WithCurrent(func(time.Time) error {
					t.Fatal("used roster after original peer elapsed cutoff")
					return nil
				})
			}
			if !errors.Is(err, errTime) {
				t.Fatalf("want expired peer at final store sample, got %v", err)
			}
		})
	}
}

func TestRosterReadProjectsRemainingPeerLifetime(t *testing.T) {
	view, _ := RosterFixture(t)
	pub := view.guard.publisher
	frame := view.guard.match.frame
	utc, local := pub.store.lastTime, pub.store.lastElapsed
	if err := pub.peer.whileCurrent(func(time.Time) error {
		return pub.peer.advance(frame, local.Add(3*time.Second))
	}); err != nil {
		t.Fatal(err)
	}
	pub.store.clock = func() (time.Time, time.Time) { return utc, local.Add(2 * time.Second) }
	original := pub.store.history()
	replay, err := pub.prepare(frame)
	if err != nil {
		t.Fatal(err)
	}
	if accepted, err := pub.store.publish(replay); err != nil || accepted != original {
		t.Fatalf("replay changed history: %v", err)
	}
	data, err := view.Read()
	if err != nil || !data.ValidUntil.Equal(utc.Add(time.Second)) {
		t.Fatalf("roster cutoff %v, want %v: %v", data.ValidUntil, utc.Add(time.Second), err)
	}
}
