//go:build linux

package capture

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"image"
	"image/png"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/kbinani/screenshot"
)

// Linux: on Wayland (Fedora's default) apps may not read the screen
// directly, so we ask the desktop through xdg-desktop-portal. GNOME asks
// once whether to allow it. On X11 we read the screen directly.

func wayland() bool { return os.Getenv("WAYLAND_DISPLAY") != "" }

func displays() ([]Display, error) {
	if wayland() {
		// The portal captures all monitors as one image.
		return []Display{{Index: 0, Name: "All screens"}}, nil
	}
	n := screenshot.NumActiveDisplays()
	if n == 0 {
		return nil, fmt.Errorf("no X11 displays found (is DISPLAY set?)")
	}
	out := make([]Display, n)
	for i := range n {
		b := screenshot.GetDisplayBounds(i)
		out[i] = Display{Index: i, Name: fmt.Sprintf("Display %d", i+1), Width: b.Dx(), Height: b.Dy()}
	}
	return out, nil
}

func capture(index int) (image.Image, error) {
	if wayland() {
		if index != 0 {
			return nil, fmt.Errorf("on Wayland only display 0 (all screens) is available")
		}
		return portalScreenshot()
	}
	if n := screenshot.NumActiveDisplays(); index < 0 || index >= n {
		return nil, fmt.Errorf("display %d does not exist (have %d)", index, n)
	}
	return screenshot.CaptureDisplay(index)
}

func portalScreenshot() (image.Image, error) {
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return nil, fmt.Errorf("connect to session bus (run peek inside your desktop session): %w", err)
	}
	defer conn.Close()

	tok := make([]byte, 8)
	rand.Read(tok)
	token := "peek_" + hex.EncodeToString(tok)
	sender := strings.ReplaceAll(strings.TrimPrefix(conn.Names()[0], ":"), ".", "_")
	reqPath := dbus.ObjectPath("/org/freedesktop/portal/desktop/request/" + sender + "/" + token)

	// Subscribe before calling so the response can't be missed.
	if err := conn.AddMatchSignal(
		dbus.WithMatchObjectPath(reqPath),
		dbus.WithMatchInterface("org.freedesktop.portal.Request"),
		dbus.WithMatchMember("Response"),
	); err != nil {
		return nil, err
	}
	sigs := make(chan *dbus.Signal, 4)
	conn.Signal(sigs)

	obj := conn.Object("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop")
	opts := map[string]dbus.Variant{
		"handle_token": dbus.MakeVariant(token),
		"interactive":  dbus.MakeVariant(false),
	}
	var handle dbus.ObjectPath
	if err := obj.Call("org.freedesktop.portal.Screenshot.Screenshot", 0, "", opts).Store(&handle); err != nil {
		return nil, fmt.Errorf("screenshot portal: %w", err)
	}

	timeout := time.After(60 * time.Second) // room for the one-time permission prompt
	for {
		select {
		case s := <-sigs:
			if s.Path != handle && s.Path != reqPath || len(s.Body) < 2 {
				continue
			}
			code, _ := s.Body[0].(uint32)
			if code != 0 {
				return nil, fmt.Errorf("screenshot was refused by the desktop (response %d); allow peek when GNOME asks, or check Settings → Apps", code)
			}
			results, _ := s.Body[1].(map[string]dbus.Variant)
			uri, _ := results["uri"].Value().(string)
			return readAndRemove(uri)
		case <-timeout:
			return nil, fmt.Errorf("timed out waiting for the screenshot portal")
		}
	}
}

func readAndRemove(uri string) (image.Image, error) {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "file" {
		return nil, fmt.Errorf("portal returned unexpected uri %q", uri)
	}
	defer os.Remove(u.Path) // the portal saves into ~/Pictures; don't litter
	f, err := os.Open(u.Path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return png.Decode(f)
}
