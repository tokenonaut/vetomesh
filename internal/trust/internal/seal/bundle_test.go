package seal

import (
	"testing"
	"time"
)

func TestCurrentGuardSerializesUseOfTheSameReceipt(t *testing.T) {
	now := time.Now()
	b := Bundle{clock: &receiptClock{highWater: now.UTC()}, checkedAt: now.UTC(), startedAt: now, validUntil: now.UTC().Add(time.Minute)}
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan bool, 1)
	go func() { done <- b.WithCurrent(func(time.Time) { close(entered); <-release }) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("guard did not enter")
	}
	held := !b.clock.mu.TryLock()
	if !held {
		b.clock.mu.Unlock()
	}
	attempt := make(chan bool, 1)
	go func() { attempt <- b.CurrentAt(now.UTC().Add(time.Second)) }()
	close(release)
	for _, result := range []chan bool{done, attempt} {
		select {
		case ok := <-result:
			if !ok {
				t.Fatal("current receipt rejected")
			}
		case <-time.After(time.Second):
			t.Fatal("receipt deadlocked")
		}
	}
	if !held || b.CurrentAt(now.UTC()) {
		t.Fatal("shared high-water mark was not guarded through use")
	}
	if !b.ElapsedDeadline().Equal(now.Add(time.Minute)) {
		t.Fatal("elapsed cutoff changed")
	}
	b.startedAt = now.Add(-time.Hour)
	if b.WithCurrent(func(time.Time) { t.Error("expired elapsed lifetime accepted") }) {
		t.Fatal("expired receipt entered the callback")
	}
}
