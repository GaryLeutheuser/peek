// Package capture takes screenshots of the local machine. It can only read
// pixels; nothing in this package (or anywhere in peek) sends input.
package capture

import (
	"bytes"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"

	"golang.org/x/image/draw"
)

// Display describes one capturable screen. Width/Height may be 0 when the
// platform can't report them cheaply.
type Display struct {
	Index  int    `json:"index"`
	Name   string `json:"name"`
	Width  int    `json:"width"`
	Height int    `json:"height"`
}

// Displays lists capturable screens on this machine. Index 0 is the primary.
func Displays() ([]Display, error) { return displays() }

// Capture grabs display index.
func Capture(index int) (image.Image, error) { return capture(index) }

// Options control post-processing.
type Options struct {
	MaxEdge int     // downscale so the longest edge is at most this; 0 = no limit
	Format  string  // "jpeg" (default) or "png"
	Quality int     // JPEG quality, default 80
	Crop    *Region // optional crop, applied before scaling
}

// Region is a crop rectangle in fractions of the full image (0..1).
type Region struct{ X, Y, W, H float64 }

// Validate checks that the region lies inside the unit square.
func (r Region) Validate() error {
	if r.W <= 0 || r.H <= 0 || r.X < 0 || r.Y < 0 || r.X+r.W > 1.0001 || r.Y+r.H > 1.0001 {
		return fmt.Errorf("crop must be fractions within 0..1 with positive size, got %+v", r)
	}
	return nil
}

// Encode crops, scales and encodes img. It returns the bytes, MIME type and
// final size.
func Encode(img image.Image, o Options) ([]byte, string, image.Point, error) {
	if o.Crop != nil {
		if err := o.Crop.Validate(); err != nil {
			return nil, "", image.Point{}, err
		}
		b := img.Bounds()
		w, h := float64(b.Dx()), float64(b.Dy())
		rect := image.Rect(
			b.Min.X+int(o.Crop.X*w), b.Min.Y+int(o.Crop.Y*h),
			b.Min.X+int((o.Crop.X+o.Crop.W)*w), b.Min.Y+int((o.Crop.Y+o.Crop.H)*h),
		).Intersect(b)
		if rect.Empty() {
			return nil, "", image.Point{}, fmt.Errorf("crop is empty")
		}
		dst := image.NewRGBA(image.Rect(0, 0, rect.Dx(), rect.Dy()))
		draw.Draw(dst, dst.Bounds(), img, rect.Min, draw.Src)
		img = dst
	}
	if o.MaxEdge > 0 {
		img = scale(img, o.MaxEdge)
	}
	var buf bytes.Buffer
	switch o.Format {
	case "png":
		if err := png.Encode(&buf, img); err != nil {
			return nil, "", image.Point{}, err
		}
		return buf.Bytes(), "image/png", img.Bounds().Size(), nil
	case "", "jpeg", "jpg":
		q := o.Quality
		if q <= 0 || q > 100 {
			q = 80
		}
		if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: q}); err != nil {
			return nil, "", image.Point{}, err
		}
		return buf.Bytes(), "image/jpeg", img.Bounds().Size(), nil
	default:
		return nil, "", image.Point{}, fmt.Errorf("unknown format %q", o.Format)
	}
}

func scale(img image.Image, maxEdge int) image.Image {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	long := max(w, h)
	if long <= maxEdge {
		return img
	}
	nw, nh := w*maxEdge/long, h*maxEdge/long
	dst := image.NewRGBA(image.Rect(0, 0, max(nw, 1), max(nh, 1)))
	draw.CatmullRom.Scale(dst, dst.Bounds(), img, b, draw.Src, nil)
	return dst
}
