//go:build windows

package capture

import (
	"fmt"
	"image"
	"syscall"

	"github.com/kbinani/screenshot"
)

func init() {
	// Without per-monitor DPI awareness Windows hands us a scaled-down,
	// blurry virtual screen on HiDPI displays.
	user32 := syscall.NewLazyDLL("user32.dll")
	if p := user32.NewProc("SetProcessDpiAwarenessContext"); p.Find() == nil {
		const perMonitorAwareV2 = ^uintptr(3) // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
		p.Call(perMonitorAwareV2)
	}
}

func displays() ([]Display, error) {
	n := screenshot.NumActiveDisplays()
	if n == 0 {
		return nil, fmt.Errorf("no displays found (is peek running inside your desktop session?)")
	}
	out := make([]Display, n)
	for i := range n {
		b := screenshot.GetDisplayBounds(i)
		out[i] = Display{Index: i, Name: fmt.Sprintf("Display %d", i+1), Width: b.Dx(), Height: b.Dy()}
	}
	return out, nil
}

func capture(index int) (image.Image, error) {
	if n := screenshot.NumActiveDisplays(); index < 0 || index >= n {
		return nil, fmt.Errorf("display %d does not exist (have %d)", index, n)
	}
	return screenshot.CaptureDisplay(index)
}
