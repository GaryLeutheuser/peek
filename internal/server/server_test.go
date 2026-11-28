package server_test

import (
	"context"
	"crypto/tls"
	"errors"
	"image"
	"image/color"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/GaryLeutheuser/peek/internal/capture"
	"github.com/GaryLeutheuser/peek/internal/client"
	"github.com/GaryLeutheuser/peek/internal/discovery"
	"github.com/GaryLeutheuser/peek/internal/identity"
	"github.com/GaryLeutheuser/peek/internal/server"
)

type side struct {
	id    *identity.Identity
	store *identity.Store
}

func newSide(t *testing.T, name string) side {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("PEEK_NAME", name)
	id, err := identity.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return side{id, identity.NewStore(dir)}
}

func fakeScreen(int) (image.Image, error) {
	img := image.NewRGBA(image.Rect(0, 0, 3200, 1800))
	for x := range 3200 {
		img.Set(x, 900, color.White)
	}
	return img, nil
}

// start runs a sharer on loopback and returns its address and a hook to
// learn the latest pairing code.
func start(t *testing.T, sh side, allowPair bool) (*server.Server, string, func() string) {
	t.Helper()
	codes := make(chan string, 4)
	srv := &server.Server{
		ID: sh.id, Store: sh.store, AllowPairing: allowPair,
		OnCode: func(_, _, code string) { codes <- code },
		Displays: func() ([]capture.Display, error) {
			return []capture.Display{{Index: 0, Name: "fake", Width: 3200, Height: 1800}}, nil
		},
		Capture: fakeScreen,
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := srv.HTTPServer()
	go hs.Serve(tls.NewListener(ln, srv.TLSConfig()))
	t.Cleanup(func() { hs.Close() })
	return srv, ln.Addr().String(), func() string { return <-codes }
}

func pair(t *testing.T, v side, sh side, addr string, code func() string, typed string) error {
	t.Helper()
	c := &client.Client{ID: v.id, Store: v.store}
	return c.Pair(context.Background(), discovery.Device{Name: "pc", FP: sh.id.FP, Addr: addr},
		func(string) (string, error) {
			got := code()
			if typed != "" {
				return typed, nil
			}
			return got, nil
		})
}

func status(err error) int {
	var he *client.HTTPError
	if errors.As(err, &he) {
		return he.Status
	}
	return 0
}

func TestPairThenCapture(t *testing.T) {
	sh, v := newSide(t, "pc"), newSide(t, "laptop")
	_, addr, code := start(t, sh, true)
	if err := pair(t, v, sh, addr, code, ""); err != nil {
		t.Fatalf("pair: %v", err)
	}
	if _, ok := sh.store.Get(v.id.FP, identity.RoleViewer); !ok {
		t.Fatal("sharer did not pin viewer")
	}
	p, err := v.store.FindSharer("")
	if err != nil {
		t.Fatal(err)
	}
	c := &client.Client{ID: v.id, Store: v.store}
	shot, err := c.Capture(context.Background(), p, client.ShotRequest{MaxEdge: 1568, Format: "jpeg"})
	if err != nil {
		t.Fatalf("capture: %v", err)
	}
	if shot.Width != 1568 || shot.Height != 882 || shot.SourceW != 3200 || shot.MIME != "image/jpeg" {
		t.Fatalf("unexpected shot %+v", *shot)
	}
	crop, err := c.Capture(context.Background(), p, client.ShotRequest{Format: "png", Crop: "0.5,0.5,0.5,0.5"})
	if err != nil || crop.Width != 1600 || crop.Height != 900 {
		t.Fatalf("crop: %v %+v", err, crop)
	}
}

func TestWrongCodeDoesNotPair(t *testing.T) {
	sh, v := newSide(t, "pc"), newSide(t, "laptop")
	_, addr, code := start(t, sh, true)
	err := pair(t, v, sh, addr, code, "999999x")
	if err == nil {
		t.Fatal("pairing with wrong code succeeded")
	}
	if ps, _ := sh.store.List(); len(ps) != 0 {
		t.Fatalf("sharer pinned something: %+v", ps)
	}
	if ps, _ := v.store.List(); len(ps) != 0 {
		t.Fatalf("viewer pinned something: %+v", ps)
	}
}

func TestUnpairedAndRevokedRejected(t *testing.T) {
	sh, v, stranger := newSide(t, "pc"), newSide(t, "laptop"), newSide(t, "stranger")
	_, addr, code := start(t, sh, true)
	if err := pair(t, v, sh, addr, code, ""); err != nil {
		t.Fatal(err)
	}
	peer := identity.Peer{Name: "pc", FP: sh.id.FP, Role: identity.RoleSharer, LastAddr: addr}

	// A stranger who learns the sharer's fingerprint still can't capture.
	sc := &client.Client{ID: stranger.id, Store: stranger.store}
	if _, err := sc.Capture(context.Background(), peer, client.ShotRequest{}); status(err) != http.StatusForbidden {
		t.Fatalf("stranger: want 403, got %v", err)
	}

	// Revoking on the sharer takes effect without restarting it.
	if _, err := sh.store.Remove("laptop"); err != nil {
		t.Fatal(err)
	}
	vc := &client.Client{ID: v.id, Store: v.store}
	if _, err := vc.Capture(context.Background(), peer, client.ShotRequest{}); status(err) != http.StatusForbidden {
		t.Fatalf("revoked: want 403, got %v", err)
	}
}

func TestPairingDisabled(t *testing.T) {
	sh, v := newSide(t, "pc"), newSide(t, "laptop")
	_, addr, _ := start(t, sh, false)
	c := &client.Client{ID: v.id, Store: v.store}
	err := c.Pair(context.Background(), discovery.Device{Name: "pc", FP: sh.id.FP, Addr: addr},
		func(string) (string, error) { t.Fatal("should not prompt"); return "", nil })
	if err == nil {
		t.Fatal("pairing should be refused")
	}
}

func TestExchangeWithoutRequestRefused(t *testing.T) {
	sh, v := newSide(t, "pc"), newSide(t, "laptop")
	_, addr, _ := start(t, sh, true)
	// Skip /pair/request: confirm and exchange must be refused.
	tc := &tls.Config{InsecureSkipVerify: true, Certificates: []tls.Certificate{v.id.Cert}}
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: tc}}
	resp, err := hc.Post("https://"+addr+"/pair/confirm", "application/json", strings.NewReader(`{"MAC":"AAAA"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("want 403, got %d", resp.StatusCode)
	}
}

func TestPinnedFingerprintMismatch(t *testing.T) {
	sh, v, other := newSide(t, "pc"), newSide(t, "laptop"), newSide(t, "impostor")
	_, addr, _ := start(t, other, true) // impostor answers at the address
	c := &client.Client{ID: v.id, Store: v.store}
	peer := identity.Peer{Name: "pc", FP: sh.id.FP, Role: identity.RoleSharer, LastAddr: addr}
	if _, err := c.Capture(context.Background(), peer, client.ShotRequest{}); err == nil {
		t.Fatal("client talked to a server with the wrong certificate")
	}
}
