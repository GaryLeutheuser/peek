//go:build darwin

package capture

import (
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// macOS: shell out to the system screencapture tool. It needs the Screen
// Recording permission for whichever app launched peek (e.g. your terminal).

func displays() ([]Display, error) {
	out, err := exec.Command("/usr/sbin/system_profiler", "SPDisplaysDataType", "-json").Output()
	if err != nil {
		return []Display{{Index: 0, Name: "Main display"}}, nil
	}
	var doc struct {
		Items []struct {
			Displays []struct {
				Name string `json:"_name"`
				Main string `json:"spdisplays_main"`
			} `json:"spdisplays_ndrvs"`
		} `json:"SPDisplaysDataType"`
	}
	if json.Unmarshal(out, &doc) != nil {
		return []Display{{Index: 0, Name: "Main display"}}, nil
	}
	var ds []Display
	for _, gpu := range doc.Items {
		for _, d := range gpu.Displays {
			ds = append(ds, Display{Name: d.Name})
			if strings.HasSuffix(d.Main, "yes") && len(ds) > 1 { // keep main first
				ds[0], ds[len(ds)-1] = ds[len(ds)-1], ds[0]
			}
		}
	}
	if len(ds) == 0 {
		ds = []Display{{Name: "Main display"}}
	}
	for i := range ds {
		ds[i].Index = i
	}
	return ds, nil
}

func capture(index int) (image.Image, error) {
	if index < 0 {
		return nil, fmt.Errorf("bad display %d", index)
	}
	dir, err := os.MkdirTemp("", "peek-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "shot.png")
	// -x: no sound; -D: 1-based display number (1 = main).
	cmd := exec.Command("/usr/sbin/screencapture", "-x", "-t", "png", "-D", fmt.Sprint(index+1), path)
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("screencapture: %v: %s", err, strings.TrimSpace(string(out)))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("screencapture produced no image (grant Screen Recording permission to your terminal in System Settings → Privacy & Security): %w", err)
	}
	defer f.Close()
	return png.Decode(f)
}
