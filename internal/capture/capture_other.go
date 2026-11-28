//go:build !windows && !linux && !darwin

package capture

import (
	"errors"
	"image"
)

var errUnsupported = errors.New("screen capture is not supported on this OS")

func displays() ([]Display, error)     { return nil, errUnsupported }
func capture(int) (image.Image, error) { return nil, errUnsupported }
