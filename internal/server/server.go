// Package server is the sharer: it answers screenshot requests from paired
// viewers. It exposes exactly two read-only operations (list displays,
// capture) plus the pairing handshake. There is no input, file or command
// endpoint, by design.
package server

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/GaryLeutheuser/peek/internal/capture"
	"github.com/GaryLeutheuser/peek/internal/identity"
	"github.com/GaryLeutheuser/peek/internal/pairing"
)

const DefaultPort = 47821

// Wire types shared with the client.
type (
	PairRequest   struct{ Name string }
	PairRequested struct{ SharerName string }
	PairExchange  struct{ MsgA []byte }
	PairExchanged struct{ MsgB, MAC []byte }
	PairConfirm   struct{ MAC []byte }
)

// Server is a running sharer.
type Server struct {
	ID           *identity.Identity
	Store        *identity.Store
	AllowPairing bool

	// OnCode is called when a viewer asks to pair; show the code to the user.
	OnCode func(viewerName, viewerFP, code string)
	// OnPaired is called after a viewer is pinned.
	OnPaired func(viewerName string)
	// OnPairFailed is called when a pairing attempt fails; locked means
	// pairing is now off until restart.
	OnPairFailed func(viewerName string, failures int, locked bool)
	// OnCapture is called after each screenshot is served.
	OnCapture func(viewerName string, display int, size image.Point, bytes int)

	// Overridable for tests.
	Displays func() ([]capture.Display, error)
	Capture  func(int) (image.Image, error)

	pair    *pairing.Sharer
	capMu   sync.Mutex // one capture at a time
	initOne sync.Once
}

func (s *Server) init() {
	s.initOne.Do(func() {
		s.pair = &pairing.Sharer{FP: s.ID.FP}
		if s.Displays == nil {
			s.Displays = capture.Displays
		}
		if s.Capture == nil {
			s.Capture = capture.Capture
		}
	})
}

// TLSConfig requires every client to present a certificate. Whether that
// certificate is trusted is decided per request: paired viewers may capture;
// unknown ones may only pair.
func (s *Server) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{s.ID.Cert},
		ClientAuth:   tls.RequireAnyClientCert,
	}
}

// Handler returns the HTTP routes.
func (s *Server) Handler() http.Handler {
	s.init()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /pair/request", s.pairRequest)
	mux.HandleFunc("POST /pair/exchange", s.pairExchange)
	mux.HandleFunc("POST /pair/confirm", s.pairConfirm)
	mux.HandleFunc("GET /v1/displays", s.paired(s.displays))
	mux.HandleFunc("GET /v1/capture", s.paired(s.capture))
	return mux
}

// HTTPServer returns an http.Server for these routes; serve it on a
// tls.NewListener(ln, s.TLSConfig()).
func (s *Server) HTTPServer() *http.Server {
	return &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          log.New(discard{}, "", 0), // TLS probes from unknown hosts are noise
	}
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

func clientFP(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	return identity.Fingerprint(r.TLS.PeerCertificates[0].Raw)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, err error) { http.Error(w, err.Error(), code) }

func (s *Server) paired(h func(http.ResponseWriter, *http.Request, identity.Peer)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.Store.Get(clientFP(r), identity.RoleViewer)
		if !ok {
			fail(w, http.StatusForbidden, errors.New("this device is not paired with this screen"))
			return
		}
		h(w, r, p)
	}
}

func (s *Server) pairRequest(w http.ResponseWriter, r *http.Request) {
	if !s.AllowPairing {
		fail(w, http.StatusForbidden, errors.New("pairing is turned off on this screen"))
		return
	}
	var req PairRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	name := sanitize(req.Name)
	fp := clientFP(r)
	code, err := s.pair.Request(fp, name)
	if err != nil {
		status := http.StatusConflict
		if errors.Is(err, pairing.ErrLocked) {
			status = http.StatusForbidden
		} else if errors.Is(err, pairing.ErrTooSoon) {
			status = http.StatusTooManyRequests
		}
		fail(w, status, err)
		return
	}
	if s.OnCode != nil {
		s.OnCode(name, fp, code)
	}
	writeJSON(w, PairRequested{SharerName: s.ID.Name})
}

func (s *Server) pairExchange(w http.ResponseWriter, r *http.Request) {
	var req PairExchange
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	msgB, mac, err := s.pair.Exchange(clientFP(r), req.MsgA)
	if err != nil {
		fail(w, http.StatusForbidden, err)
		return
	}
	writeJSON(w, PairExchanged{MsgB: msgB, MAC: mac})
}

func (s *Server) pairConfirm(w http.ResponseWriter, r *http.Request) {
	var req PairConfirm
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	fp := clientFP(r)
	name, err := s.pair.Confirm(fp, req.MAC)
	if err != nil {
		if errors.Is(err, pairing.ErrBadCode) && s.OnPairFailed != nil {
			s.OnPairFailed("", s.pair.Failures(), s.pair.Locked())
		}
		fail(w, http.StatusForbidden, err)
		return
	}
	if err := s.Store.Put(identity.Peer{Name: name, FP: fp, Role: identity.RoleViewer, PairedAt: time.Now()}); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	if s.OnPaired != nil {
		s.OnPaired(name)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) displays(w http.ResponseWriter, r *http.Request, _ identity.Peer) {
	ds, err := s.Displays()
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, ds)
}

func (s *Server) capture(w http.ResponseWriter, r *http.Request, p identity.Peer) {
	q := r.URL.Query()
	display, _ := strconv.Atoi(q.Get("display"))
	opts := capture.Options{Format: q.Get("format")}
	opts.MaxEdge, _ = strconv.Atoi(q.Get("max_edge"))
	opts.Quality, _ = strconv.Atoi(q.Get("quality"))
	if c := q.Get("crop"); c != "" {
		reg, err := ParseCrop(c)
		if err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
		opts.Crop = &reg
	}

	s.capMu.Lock()
	img, err := s.Capture(display)
	s.capMu.Unlock()
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	src := img.Bounds().Size()
	data, mime, size, err := capture.Encode(img, opts)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", mime)
	h.Set("X-Peek-Width", strconv.Itoa(size.X))
	h.Set("X-Peek-Height", strconv.Itoa(size.Y))
	h.Set("X-Peek-Source-Width", strconv.Itoa(src.X))
	h.Set("X-Peek-Source-Height", strconv.Itoa(src.Y))
	w.Write(data)
	if s.OnCapture != nil {
		s.OnCapture(p.Name, display, size, len(data))
	}
}

// ParseCrop parses "x,y,w,h" fractions.
func ParseCrop(s string) (capture.Region, error) {
	parts := strings.Split(s, ",")
	if len(parts) != 4 {
		return capture.Region{}, fmt.Errorf("crop must be x,y,w,h")
	}
	var f [4]float64
	for i, p := range parts {
		v, err := strconv.ParseFloat(strings.TrimSpace(p), 64)
		if err != nil {
			return capture.Region{}, fmt.Errorf("crop: %w", err)
		}
		f[i] = v
	}
	reg := capture.Region{X: f[0], Y: f[1], W: f[2], H: f[3]}
	return reg, reg.Validate()
}

// sanitize keeps device names printable and short; they come from the network.
func sanitize(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r != 0x7f && b.Len() < 64 {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "unnamed device"
	}
	return b.String()
}
