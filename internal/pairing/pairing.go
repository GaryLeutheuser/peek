// Package pairing implements the 6-digit-code pairing handshake.
//
// The sharer shows a code; the user types it on the viewer. Both sides run
// CPace (a password-authenticated key exchange) with that code, binding the
// exchange to both TLS certificate fingerprints. If the codes match and no one
// is in the middle, both derive the same key and prove it with MACs; then each
// side pins the other's certificate. An attacker gets one online guess (one in
// a million) per code, and an eavesdropper learns nothing usable.
package pairing

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"

	"filippo.io/cpace"
)

const (
	CodeTTL = 2 * time.Minute
	// MaxFailures is how many failed pairing attempts a sharer tolerates per
	// run before refusing all pairing until it is restarted.
	MaxFailures = 3
	// MinRequestInterval spaces out pairing requests.
	MinRequestInterval = 3 * time.Second
)

var (
	ErrNoPending = errors.New("no pairing request is waiting (start again with `peek pair`)")
	ErrBusy      = errors.New("another device is pairing right now; try again in a minute")
	ErrExpired   = errors.New("pairing code expired; start again")
	ErrBadCode   = errors.New("pairing failed: wrong code (or someone is interfering); start again")
	ErrLocked    = errors.New("too many failed pairing attempts; restart `peek share` on that computer to pair")
	ErrTooSoon   = errors.New("pairing requested too quickly; wait a few seconds")
)

// NewCode returns a uniformly random 6-digit code.
func NewCode() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%06d", n.Int64())
}

func contextInfo(viewerFP, sharerFP string) *cpace.ContextInfo {
	return cpace.NewContextInfo("viewer:"+viewerFP, "sharer:"+sharerFP, []byte("peek-pair-v1"))
}

func macs(key []byte) (sharerMAC, viewerMAC []byte) {
	s, err := hkdf.Expand(sha256.New, key, "peek sharer confirm", 32)
	if err != nil {
		panic(err)
	}
	v, err := hkdf.Expand(sha256.New, key, "peek viewer confirm", 32)
	if err != nil {
		panic(err)
	}
	return s, v
}

// ---- viewer side ----

// Viewer is the viewer's half of a pairing in progress.
type Viewer struct{ st *cpace.State }

// ViewerStart begins pairing with the code the user typed.
func ViewerStart(code, viewerFP, sharerFP string) (msgA []byte, v *Viewer, err error) {
	msgA, st, err := cpace.Start(code, contextInfo(viewerFP, sharerFP))
	if err != nil {
		return nil, nil, err
	}
	return msgA, &Viewer{st: st}, nil
}

// Finish checks the sharer's proof and returns the viewer's proof to send back.
func (v *Viewer) Finish(msgB, sharerMAC []byte) (viewerMAC []byte, err error) {
	key, err := v.st.Finish(msgB)
	if err != nil {
		return nil, ErrBadCode
	}
	wantS, vm := macs(key)
	if !hmac.Equal(wantS, sharerMAC) {
		return nil, ErrBadCode
	}
	return vm, nil
}

// ---- sharer side ----

type pending struct {
	viewerFP, viewerName, code string
	expires                    time.Time
	key                        []byte // set after Exchange; code is then spent
}

// Sharer tracks at most one pairing in progress.
//
// Each code allows one guess, but without a cap an attacker could keep
// requesting fresh codes and guessing. So every Exchange counts as an attempt
// (a viewer can tell whether its guess was right from the Exchange reply
// alone, without ever calling Confirm), only a successful Confirm refunds it,
// and after MaxFailures the sharer refuses pairing until restarted.
type Sharer struct {
	FP  string
	Now func() time.Time

	mu          sync.Mutex
	p           *pending
	failures    int
	lastRequest time.Time
}

// Failures returns the number of failed attempts so far.
func (s *Sharer) Failures() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failures
}

// Locked reports whether pairing has been shut off for this run.
func (s *Sharer) Locked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failures >= MaxFailures
}

func (s *Sharer) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Request starts a pairing for viewerFP and returns the code to display.
func (s *Sharer) Request(viewerFP, viewerName string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failures >= MaxFailures {
		return "", ErrLocked
	}
	if !s.lastRequest.IsZero() && s.now().Sub(s.lastRequest) < MinRequestInterval {
		return "", ErrTooSoon
	}
	if s.p != nil && s.p.viewerFP != viewerFP && s.now().Before(s.p.expires) {
		return "", ErrBusy
	}
	s.lastRequest = s.now()
	s.p = &pending{viewerFP: viewerFP, viewerName: viewerName, code: NewCode(), expires: s.now().Add(CodeTTL)}
	return s.p.code, nil
}

// Exchange answers the viewer's first PAKE message. The code is spent here:
// whatever happens next, the viewer must request a new code to try again.
func (s *Sharer) Exchange(viewerFP string, msgA []byte) (msgB, sharerMAC []byte, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.p
	if p == nil || p.viewerFP != viewerFP || p.key != nil {
		return nil, nil, ErrNoPending
	}
	if !s.now().Before(p.expires) {
		s.p = nil
		return nil, nil, ErrExpired
	}
	s.failures++ // provisional; refunded by a successful Confirm
	msgB, key, err := cpace.Exchange(p.code, contextInfo(viewerFP, s.FP), msgA)
	if err != nil {
		s.p = nil
		return nil, nil, ErrBadCode
	}
	p.key = key
	sm, _ := macs(key)
	return msgB, sm, nil
}

// Confirm checks the viewer's proof. On success it returns the viewer's name
// and the caller should pin the viewer. The pending pairing always ends here.
func (s *Sharer) Confirm(viewerFP string, viewerMAC []byte) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.p
	if p == nil || p.viewerFP != viewerFP || p.key == nil {
		return "", ErrNoPending
	}
	s.p = nil
	if !s.now().Before(p.expires) {
		return "", ErrExpired
	}
	_, want := macs(p.key)
	if !hmac.Equal(want, viewerMAC) {
		return "", ErrBadCode
	}
	s.failures--
	return p.viewerName, nil
}

// Active reports whether a pairing is waiting for viewerFP.
func (s *Sharer) Active(viewerFP string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.p != nil && s.p.viewerFP == viewerFP && s.now().Before(s.p.expires)
}
