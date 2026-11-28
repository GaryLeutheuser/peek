// Package discovery finds peek sharers on the local network via mDNS/Bonjour.
package discovery

import (
	"context"
	"net"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/grandcat/zeroconf"
)

const service = "_peek._tcp"

// Device is a sharer seen on the network.
type Device struct {
	Name string
	FP   string
	OS   string
	Addr string // host:port
}

// Advertise announces this sharer. Call Shutdown on the result to stop.
func Advertise(name, fp string, port int) (*zeroconf.Server, error) {
	txt := []string{"v=1", "id=" + fp, "os=" + runtime.GOOS}
	return zeroconf.Register(name, service, "local.", port, txt, nil)
}

// Browse lists sharers that answer within timeout.
func Browse(ctx context.Context, timeout time.Duration) ([]Device, error) {
	r, err := zeroconf.NewResolver(nil)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	entries := make(chan *zeroconf.ServiceEntry)
	if err := r.Browse(ctx, service, "local.", entries); err != nil {
		return nil, err
	}
	seen := map[string]Device{}
	for {
		select {
		case e, ok := <-entries:
			if !ok {
				return collect(seen), nil
			}
			d := fromEntry(e)
			if d.FP != "" && d.Addr != "" {
				seen[d.FP] = d
			}
		case <-ctx.Done():
			return collect(seen), nil
		}
	}
}

// Find returns the sharer with fingerprint fp, stopping as soon as it answers.
func Find(ctx context.Context, fp string, timeout time.Duration) (Device, bool) {
	r, err := zeroconf.NewResolver(nil)
	if err != nil {
		return Device{}, false
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	entries := make(chan *zeroconf.ServiceEntry)
	if err := r.Browse(ctx, service, "local.", entries); err != nil {
		return Device{}, false
	}
	for {
		select {
		case e, ok := <-entries:
			if !ok {
				return Device{}, false
			}
			if d := fromEntry(e); d.FP == fp && d.Addr != "" {
				return d, true
			}
		case <-ctx.Done():
			return Device{}, false
		}
	}
}

func fromEntry(e *zeroconf.ServiceEntry) Device {
	d := Device{Name: unescape(e.Instance)}
	for _, t := range e.Text {
		k, v, _ := strings.Cut(t, "=")
		switch k {
		case "id":
			d.FP = v
		case "os":
			d.OS = v
		}
	}
	var ip net.IP
	if len(e.AddrIPv4) > 0 {
		ip = e.AddrIPv4[0]
	} else if len(e.AddrIPv6) > 0 {
		ip = e.AddrIPv6[0]
	}
	if ip != nil {
		d.Addr = net.JoinHostPort(ip.String(), strconv.Itoa(e.Port))
	}
	return d
}

// zeroconf returns instance names with DNS escaping (e.g. "Gary\ PC").
func unescape(s string) string { return strings.ReplaceAll(s, `\`, "") }

func collect(m map[string]Device) []Device {
	out := make([]Device, 0, len(m))
	for _, d := range m {
		out = append(out, d)
	}
	return out
}
