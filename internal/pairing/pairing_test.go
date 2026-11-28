package pairing

import (
	"errors"
	"testing"
	"time"
)

func run(t *testing.T, s *Sharer, viewerFP, typed string) error {
	t.Helper()
	code, err := s.Request(viewerFP, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	if typed == "" {
		typed = code
	}
	msgA, v, err := ViewerStart(typed, viewerFP, s.FP)
	if err != nil {
		t.Fatal(err)
	}
	msgB, sm, err := s.Exchange(viewerFP, msgA)
	if err != nil {
		return err
	}
	vm, err := v.Finish(msgB, sm)
	if err != nil {
		return err
	}
	_, err = s.Confirm(viewerFP, vm)
	return err
}

func TestPairSuccess(t *testing.T) {
	s := &Sharer{FP: "sharerfp"}
	if err := run(t, s, "viewerfp", ""); err != nil {
		t.Fatalf("pair failed: %v", err)
	}
	if s.Active("viewerfp") {
		t.Fatal("pending pairing should be cleared after success")
	}
}

func TestWrongCodeFailsAndBurnsCode(t *testing.T) {
	s := &Sharer{FP: "sharerfp"}
	code, _ := s.Request("viewerfp", "laptop")
	wrong := "000000"
	if code == wrong {
		wrong = "000001"
	}
	msgA, v, _ := ViewerStart(wrong, "viewerfp", s.FP)
	msgB, sm, err := s.Exchange("viewerfp", msgA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Finish(msgB, sm); !errors.Is(err, ErrBadCode) {
		t.Fatalf("viewer should reject, got %v", err)
	}
	// A second attempt with the right code must not be accepted on the same request.
	msgA2, _, _ := ViewerStart(code, "viewerfp", s.FP)
	if _, _, err := s.Exchange("viewerfp", msgA2); !errors.Is(err, ErrNoPending) {
		t.Fatalf("code should be spent after one attempt, got %v", err)
	}
}

func TestMITMFingerprintMismatchFails(t *testing.T) {
	// Viewer thinks it is talking to a different certificate than the sharer's
	// real one (as when someone relays the connection): keys must not match.
	s := &Sharer{FP: "realsharer"}
	code, _ := s.Request("viewerfp", "laptop")
	msgA, v, _ := ViewerStart(code, "viewerfp", "attackercert")
	msgB, sm, err := s.Exchange("viewerfp", msgA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Finish(msgB, sm); !errors.Is(err, ErrBadCode) {
		t.Fatalf("expected failure, got %v", err)
	}
}

func TestExpiredCode(t *testing.T) {
	now := time.Now()
	s := &Sharer{FP: "sharerfp", Now: func() time.Time { return now }}
	code, _ := s.Request("viewerfp", "laptop")
	now = now.Add(CodeTTL + time.Second)
	msgA, _, _ := ViewerStart(code, "viewerfp", s.FP)
	if _, _, err := s.Exchange("viewerfp", msgA); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected expired, got %v", err)
	}
}

// clock returns a Sharer with a fake clock and a function to advance it.
func clock() (*Sharer, func(time.Duration)) {
	now := time.Now()
	s := &Sharer{FP: "sharerfp", Now: func() time.Time { return now }}
	return s, func(d time.Duration) { now = now.Add(d) }
}

// guessWrong makes one failed pairing attempt the way an attacker would:
// request a code, send a guess, and read the answer without confirming.
func guessWrong(t *testing.T, s *Sharer, viewerFP string) {
	t.Helper()
	code, err := s.Request(viewerFP, "attacker")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	guess := "000000"
	if code == guess {
		guess = "000001"
	}
	msgA, v, _ := ViewerStart(guess, viewerFP, s.FP)
	msgB, sm, err := s.Exchange(viewerFP, msgA)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if _, err := v.Finish(msgB, sm); err == nil {
		t.Fatal("wrong guess accepted")
	}
}

func TestLockoutAfterRepeatedFailures(t *testing.T) {
	s, advance := clock()
	for range MaxFailures {
		guessWrong(t, s, "attacker")
		advance(MinRequestInterval)
	}
	if !s.Locked() {
		t.Fatalf("expected lock after %d failures, have %d", MaxFailures, s.Failures())
	}
	// Even the legitimate viewer is refused until restart.
	if _, err := s.Request("viewerfp", "laptop"); !errors.Is(err, ErrLocked) {
		t.Fatalf("expected locked, got %v", err)
	}
}

func TestSuccessRefundsAttempt(t *testing.T) {
	s, advance := clock()
	guessWrong(t, s, "viewerfp")
	advance(MinRequestInterval)
	if err := run(t, s, "viewerfp", ""); err != nil {
		t.Fatal(err)
	}
	if s.Failures() != 1 {
		t.Fatalf("a successful pairing should not count as a failure; failures=%d", s.Failures())
	}
}

func TestRequestsRateLimited(t *testing.T) {
	s, advance := clock()
	if _, err := s.Request("viewerfp", "laptop"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Request("viewerfp", "laptop"); !errors.Is(err, ErrTooSoon) {
		t.Fatalf("expected too soon, got %v", err)
	}
	advance(MinRequestInterval)
	if _, err := s.Request("viewerfp", "laptop"); err != nil {
		t.Fatalf("after waiting: %v", err)
	}
}

func TestOtherViewerBlockedWhilePending(t *testing.T) {
	s, advance := clock()
	s.Request("viewer1", "a")
	advance(MinRequestInterval)
	if _, err := s.Request("viewer2", "b"); !errors.Is(err, ErrBusy) {
		t.Fatalf("expected busy, got %v", err)
	}
	msgA, _, _ := ViewerStart("123456", "viewer2", s.FP)
	if _, _, err := s.Exchange("viewer2", msgA); !errors.Is(err, ErrNoPending) {
		t.Fatalf("viewer2 must not use viewer1's request, got %v", err)
	}
}

func TestCodesAreSixDigits(t *testing.T) {
	for range 100 {
		if c := NewCode(); len(c) != 6 {
			t.Fatalf("bad code %q", c)
		}
	}
}
