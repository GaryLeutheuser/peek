// Package client is the viewer side: pairing with sharers and fetching
// screenshots from them over pinned, mutually authenticated TLS.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/GaryLeutheuser/peek/internal/capture"
	"github.com/GaryLeutheuser/peek/internal/discovery"
	"github.com/GaryLeutheuser/peek/internal/identity"
	"github.com/GaryLeutheuser/peek/internal/pairing"
	"github.com/GaryLeutheuser/peek/internal/server"
)

type Client struct {
	ID    *identity.Identity
	Store *identity.Store
	// FindTimeout bounds the network lookup when a peer's last known address
	// doesn't answer. Default 4s.
	FindTimeout time.Duration
}

func (c *Client) findTimeout() time.Duration {
	if c.FindTimeout > 0 {
		return c.FindTimeout
	}
	return 4 * time.Second
}

// httpClient talks only to the server whose certificate has fingerprint fp.
func (c *Client) httpClient(fp string, timeout time.Duration) *http.Client {
	tc := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{c.ID.Cert},
		// Self-signed certs: we skip CA checks and pin the exact certificate instead.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("server sent no certificate")
			}
			if got := identity.Fingerprint(cs.PeerCertificates[0].Raw); got != fp {
				return fmt.Errorf("screen identity mismatch (expected %s, got %s); if it was reinstalled, unpair and pair again",
					identity.Short(fp), identity.Short(got))
			}
			return nil
		},
	}
	return &http.Client{Timeout: timeout, Transport: &http.Transport{
		TLSClientConfig:     tc,
		DialContext:         (&net.Dialer{Timeout: 3 * time.Second}).DialContext, // fail fast on a stale address
		TLSHandshakeTimeout: 5 * time.Second,
	}}
}

func call(ctx context.Context, hc *http.Client, method, u string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return &HTTPError{Status: resp.StatusCode, Msg: strings.TrimSpace(string(msg))}
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

type HTTPError struct {
	Status int
	Msg    string
}

func (e *HTTPError) Error() string { return e.Msg }

// Probe connects to addr and returns the fingerprint of the certificate it
// presents. Used for pairing by address when discovery isn't available. This
// is safe without prior trust because the pairing handshake binds to this
// exact fingerprint: if someone else answered, the code check fails.
func (c *Client) Probe(ctx context.Context, addr string) (string, error) {
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config:    &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, Certificates: []tls.Certificate{c.ID.Cert}},
	}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", fmt.Errorf("can't reach %s (is `peek share` running there?): %w", addr, err)
	}
	defer conn.Close()
	cs := conn.(*tls.Conn).ConnectionState()
	if len(cs.PeerCertificates) == 0 {
		return "", errors.New("no certificate from " + addr)
	}
	return identity.Fingerprint(cs.PeerCertificates[0].Raw), nil
}

// Pair runs the pairing handshake with dev. promptCode is called once the
// sharer is showing its code.
func (c *Client) Pair(ctx context.Context, dev discovery.Device, promptCode func(sharerName string) (string, error)) error {
	hc := c.httpClient(dev.FP, 30*time.Second)
	base := "https://" + dev.Addr
	var req server.PairRequested
	if err := call(ctx, hc, "POST", base+"/pair/request", server.PairRequest{Name: c.ID.Name}, &req); err != nil {
		return fmt.Errorf("ask %s to pair: %w", dev.Name, err)
	}
	code, err := promptCode(req.SharerName)
	if err != nil {
		return err
	}
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	msgA, v, err := pairing.ViewerStart(code, c.ID.FP, dev.FP)
	if err != nil {
		return err
	}
	var ex server.PairExchanged
	if err := call(ctx, hc, "POST", base+"/pair/exchange", server.PairExchange{MsgA: msgA}, &ex); err != nil {
		return err
	}
	vm, err := v.Finish(ex.MsgB, ex.MAC)
	if err != nil {
		return err
	}
	if err := call(ctx, hc, "POST", base+"/pair/confirm", server.PairConfirm{MAC: vm}, nil); err != nil {
		return err
	}
	name := req.SharerName
	if name == "" {
		name = dev.Name
	}
	return c.Store.Put(identity.Peer{Name: name, FP: dev.FP, Role: identity.RoleSharer, OS: dev.OS, LastAddr: dev.Addr, PairedAt: time.Now()})
}

// withPeer runs f against p, trying its last known address first and then
// looking it up on the network.
func (c *Client) withPeer(ctx context.Context, p identity.Peer, timeout time.Duration, f func(base string, hc *http.Client) error) error {
	hc := c.httpClient(p.FP, timeout)
	if p.LastAddr != "" {
		err := f("https://"+p.LastAddr, hc)
		if err == nil || !isNetErr(err) {
			return err
		}
	}
	dev, ok := discovery.Find(ctx, p.FP, c.findTimeout())
	if !ok {
		return &OfflineError{Name: p.Name}
	}
	if dev.Addr != p.LastAddr || (dev.OS != "" && dev.OS != p.OS) {
		p.LastAddr = dev.Addr
		if dev.OS != "" {
			p.OS = dev.OS
		}
		_ = c.Store.Put(p)
	}
	return f("https://"+dev.Addr, hc)
}

// ResolveGrace is how long ResolveSharer waits for other screens after the
// first one answers.
const ResolveGrace = 1500 * time.Millisecond

// OfflineError means a paired screen couldn't be reached.
type OfflineError struct{ Name string }

func (e *OfflineError) Error() string {
	return e.Name + " is not reachable: is `peek share` running on it, and are both machines on the same network?"
}

// ResolveSharer picks the paired screen a request means. A non-empty query
// must match a paired screen. An empty query means "the one that's on": if
// exactly one screen is paired it is used; if several are, they are checked
// in parallel and the single online one is used (the common dual-boot case,
// where each OS on the same PC is a separate pairing).
func (c *Client) ResolveSharer(ctx context.Context, query string) (identity.Peer, error) {
	peers, err := c.Store.Sharers(query)
	if err != nil {
		return identity.Peer{}, err
	}
	switch {
	case len(peers) == 1:
		return peers[0], nil
	case len(peers) == 0 && query == "":
		return identity.Peer{}, errors.New("no paired screens yet: run `peek pair <device>`")
	case len(peers) == 0:
		return identity.Peer{}, fmt.Errorf("no paired screen named %q", query)
	}

	// Probe all in parallel. Once one answers, give the rest only a short
	// grace period: an offline screen otherwise costs a full dial timeout plus
	// a network lookup, and the usual answer is "only one is on".
	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	type res struct {
		i  int
		ok bool
	}
	done := make(chan res, len(peers)) // buffered: late probes never block
	for i, p := range peers {
		go func() {
			_, err := c.Displays(probeCtx, p)
			done <- res{i, err == nil}
		}()
	}
	var up []identity.Peer
	var grace <-chan time.Time
wait:
	for range peers {
		select {
		case r := <-done:
			if r.ok {
				up = append(up, peers[r.i])
				if grace == nil {
					grace = time.After(ResolveGrace)
				}
			}
		case <-grace:
			break wait
		}
	}
	names := func(ps []identity.Peer) string {
		n := make([]string, len(ps))
		for i, p := range ps {
			n[i] = p.Name
		}
		return strings.Join(n, ", ")
	}
	switch len(up) {
	case 1:
		return up[0], nil
	case 0:
		return identity.Peer{}, fmt.Errorf("none of your paired screens (%s) is reachable: start `peek share` on the one you want", names(peers))
	default:
		return identity.Peer{}, fmt.Errorf("several paired screens are online (%s): say which one", names(up))
	}
}

// isNetErr reports whether err means "couldn't reach the right device at that
// address" (including a different device now holding the IP), as opposed to
// the right device answering with an error.
func isNetErr(err error) bool {
	var he *HTTPError
	return !errors.As(err, &he) && !errors.Is(err, context.Canceled)
}

// Displays lists the sharer's screens.
func (c *Client) Displays(ctx context.Context, p identity.Peer) ([]capture.Display, error) {
	var ds []capture.Display
	err := c.withPeer(ctx, p, 15*time.Second, func(base string, hc *http.Client) error {
		return call(ctx, hc, "GET", base+"/v1/displays", nil, &ds)
	})
	return ds, err
}

// ShotRequest describes a capture.
type ShotRequest struct {
	Display int
	MaxEdge int
	Format  string
	Quality int
	Crop    string // "x,y,w,h" fractions, optional
}

// Shot is an encoded screenshot.
type Shot struct {
	Data             []byte
	MIME             string
	Width, Height    int
	SourceW, SourceH int
	Display          int
	Device           string
	TakenAt          time.Time
}

// Capture fetches one screenshot.
func (c *Client) Capture(ctx context.Context, p identity.Peer, r ShotRequest) (*Shot, error) {
	q := url.Values{}
	q.Set("display", strconv.Itoa(r.Display))
	if r.MaxEdge > 0 {
		q.Set("max_edge", strconv.Itoa(r.MaxEdge))
	}
	if r.Format != "" {
		q.Set("format", r.Format)
	}
	if r.Quality > 0 {
		q.Set("quality", strconv.Itoa(r.Quality))
	}
	if r.Crop != "" {
		q.Set("crop", r.Crop)
	}
	var shot *Shot
	// Generous timeout: the first Wayland capture may wait on a permission prompt.
	err := c.withPeer(ctx, p, 75*time.Second, func(base string, hc *http.Client) error {
		req, err := http.NewRequestWithContext(ctx, "GET", base+"/v1/capture?"+q.Encode(), nil)
		if err != nil {
			return err
		}
		resp, err := hc.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK {
			return &HTTPError{Status: resp.StatusCode, Msg: strings.TrimSpace(string(data))}
		}
		atoi := func(k string) int { n, _ := strconv.Atoi(resp.Header.Get(k)); return n }
		shot = &Shot{
			Data: data, MIME: resp.Header.Get("Content-Type"),
			Width: atoi("X-Peek-Width"), Height: atoi("X-Peek-Height"),
			SourceW: atoi("X-Peek-Source-Width"), SourceH: atoi("X-Peek-Source-Height"),
			Display: r.Display, Device: p.Name, TakenAt: time.Now(),
		}
		return nil
	})
	return shot, err
}
