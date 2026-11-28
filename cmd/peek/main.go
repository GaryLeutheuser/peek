// Command peek lets an AI agent on one computer look at (never control) the
// screen of another computer on the same network.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"image"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/gen2brain/beeep"

	"github.com/GaryLeutheuser/peek/internal/capture"
	"github.com/GaryLeutheuser/peek/internal/client"
	"github.com/GaryLeutheuser/peek/internal/discovery"
	"github.com/GaryLeutheuser/peek/internal/identity"
	"github.com/GaryLeutheuser/peek/internal/mcpserver"
	"github.com/GaryLeutheuser/peek/internal/pairing"
	"github.com/GaryLeutheuser/peek/internal/server"
)

const version = "0.2.0"

const usage = `peek: let an AI agent look at (never control) another computer's screen.

On the computer whose screen should be visible:
  peek share                 share this screen with paired devices (Ctrl+C to stop)

On the computer running the agent:
  peek devices               list screens found on the network
  peek pair <device>         pair with a screen (type the code it shows)
  peek shot [device]         save a screenshot (-o file, -d display, -crop x,y,w,h);
                             without a device, uses whichever paired screen is online
  peek mcp                   run the MCP server (claude mcp add peek -- peek mcp)

Either side:
  peek paired                list paired devices
  peek unpair <device>       forget a device
  peek whoami                show this device's name and fingerprint
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "share":
		err = cmdShare(args)
	case "devices":
		err = cmdDevices(args)
	case "pair":
		err = cmdPair(args)
	case "shot":
		err = cmdShot(args)
	case "mcp":
		err = cmdMCP(args)
	case "paired":
		err = cmdPaired(args)
	case "unpair":
		err = cmdUnpair(args)
	case "whoami":
		err = cmdWhoami(args)
	case "version", "-v", "--version":
		fmt.Println("peek", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "peek:", err)
		os.Exit(1)
	}
}

func setup() (*identity.Identity, *identity.Store, error) {
	dir, err := identity.Dir()
	if err != nil {
		return nil, nil, err
	}
	id, err := identity.Load(dir)
	if err != nil {
		return nil, nil, err
	}
	return id, identity.NewStore(dir), nil
}

// parse lets flags appear before or after positional args.
func parse(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for {
		fs.Parse(args)
		args = fs.Args()
		if len(args) == 0 {
			return pos
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func cmdShare(args []string) error {
	fs := flag.NewFlagSet("share", flag.ExitOnError)
	port := fs.Int("port", server.DefaultPort, "TCP port to listen on")
	noPair := fs.Bool("no-pair", false, "refuse new pairings (already-paired devices still work)")
	noNotify := fs.Bool("no-notify", false, "don't show a desktop notification for each capture")
	parse(fs, args)

	id, store, err := setup()
	if err != nil {
		return err
	}
	ds, err := capture.Displays()
	if err != nil {
		return fmt.Errorf("can't see the screen here: %w", err)
	}

	var notifyMu sync.Mutex
	var lastNotify time.Time
	srv := &server.Server{
		ID: id, Store: store, AllowPairing: !*noPair,
		OnCode: func(name, fp, code string) {
			fmt.Printf("\n  %s (%s) wants to see this screen.\n  Pairing code:  %s %s\n  Type it on that device within 2 minutes. Ignore this if it wasn't you.\n\n",
				name, identity.Short(fp), code[:3], code[3:])
			if !*noNotify {
				beeep.Notify("Peek pairing request", fmt.Sprintf("%s wants to see this screen. Code: %s", name, code), "")
			}
		},
		OnPaired: func(name string) { fmt.Printf("  ✓ Paired with %s.\n", name) },
		OnPairFailed: func(_ string, failures int, locked bool) {
			if locked {
				fmt.Printf("  ✗ Pairing failed. Too many failed attempts: pairing is now off until you restart `peek share`.\n")
				return
			}
			fmt.Printf("  ✗ Pairing failed: wrong code (%d of %d attempts used).\n", failures, pairing.MaxFailures)
		},
		OnCapture: func(name string, display int, size image.Point, n int) {
			fmt.Printf("%s  📸 %s took a screenshot (display %d, %dx%d, %d KB)\n",
				time.Now().Format(time.TimeOnly), name, display, size.X, size.Y, n/1024)
			if *noNotify {
				return
			}
			notifyMu.Lock()
			defer notifyMu.Unlock()
			if time.Since(lastNotify) > 10*time.Second {
				lastNotify = time.Now()
				beeep.Notify("Peek", name+" looked at your screen", "")
			}
		},
	}

	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", *port))
	if err != nil {
		return fmt.Errorf("listen on port %d: %w", *port, err)
	}
	zc, err := discovery.Advertise(id.Name, id.FP, *port)
	if err != nil {
		fmt.Fprintln(os.Stderr, "warning: couldn't advertise on the network (pair with `peek pair -addr`):", err)
	}

	fmt.Printf("Sharing screen of %q (%d display(s)) on port %d.\n", id.Name, len(ds), *port)
	fmt.Printf("Fingerprint %s. Paired viewers can take screenshots; nothing can control this computer.\n", identity.Short(id.FP))
	if *noPair {
		fmt.Println("New pairings are off.")
	} else {
		fmt.Println("To pair: run `peek pair` on the other computer.")
	}
	fmt.Println("Press Ctrl+C to stop sharing.")

	errc := make(chan error, 1)
	go func() {
		hs := srv.HTTPServer()
		errc <- hs.Serve(tls.NewListener(ln, srv.TLSConfig()))
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case <-sig:
		fmt.Println("\nStopped sharing.")
	case err = <-errc:
	}
	if zc != nil {
		zc.Shutdown()
	}
	return err
}

func cmdDevices(args []string) error {
	fs := flag.NewFlagSet("devices", flag.ExitOnError)
	wait := fs.Duration("wait", 3*time.Second, "how long to listen")
	parse(fs, args)
	id, store, err := setup()
	if err != nil {
		return err
	}
	devs, err := discovery.Browse(context.Background(), *wait)
	if err != nil {
		return err
	}
	var shown int
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tOS\tADDRESS\tSTATUS")
	for _, d := range devs {
		if d.FP == id.FP {
			continue // ourselves
		}
		shown++
		status := "not paired"
		if p, ok := store.Get(d.FP, identity.RoleSharer); ok {
			status = "paired"
			if p.OS != d.OS || p.LastAddr != d.Addr { // keep OS and address fresh
				p.OS, p.LastAddr = d.OS, d.Addr
				_ = store.Put(p)
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", d.Name, d.OS, d.Addr, status)
	}
	if shown == 0 {
		fmt.Println("No screens found. Run `peek share` on the other computer (same network), or pair by address with `peek pair -addr <ip>`.")
		return nil
	}
	return tw.Flush()
}

func cmdPair(args []string) error {
	fs := flag.NewFlagSet("pair", flag.ExitOnError)
	addr := fs.String("addr", "", "pair by address (ip or ip:port) instead of network discovery")
	pos := parse(fs, args)
	query := strings.Join(pos, " ")

	id, store, err := setup()
	if err != nil {
		return err
	}
	c := &client.Client{ID: id, Store: store}
	ctx := context.Background()

	var dev discovery.Device
	if *addr != "" {
		a := *addr
		if _, _, err := net.SplitHostPort(a); err != nil {
			a = net.JoinHostPort(a, strconv.Itoa(server.DefaultPort))
		}
		fp, err := c.Probe(ctx, a)
		if err != nil {
			return err
		}
		dev = discovery.Device{Name: a, FP: fp, Addr: a}
	} else {
		dev, err = pickDevice(ctx, id, store, query)
		if err != nil {
			return err
		}
	}

	fmt.Printf("Asking %s to pair…\n", dev.Name)
	err = c.Pair(ctx, dev, func(sharerName string) (string, error) {
		fmt.Printf("Enter the 6-digit code shown on %s: ", sharerName)
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return "", errors.New("no code entered")
		}
		return line, nil
	})
	if err != nil {
		return err
	}
	fmt.Printf("✓ Paired with %s. Try `peek shot`.\n", dev.Name)
	return nil
}

func pickDevice(ctx context.Context, id *identity.Identity, store *identity.Store, query string) (discovery.Device, error) {
	fmt.Println("Looking for screens on the network…")
	devs, err := discovery.Browse(ctx, 3*time.Second)
	if err != nil {
		return discovery.Device{}, err
	}
	var hits []discovery.Device
	for _, d := range devs {
		if d.FP == id.FP {
			continue
		}
		q := strings.ToLower(query)
		if query == "" || strings.EqualFold(d.Name, query) || strings.HasPrefix(strings.ToLower(d.Name), q) || (len(q) >= 6 && strings.HasPrefix(d.FP, q)) {
			hits = append(hits, d)
		}
	}
	switch len(hits) {
	case 1:
		return hits[0], nil
	case 0:
		if query == "" {
			return discovery.Device{}, errors.New("no screens found: run `peek share` on the other computer, or use `peek pair -addr <ip>`")
		}
		return discovery.Device{}, fmt.Errorf("no screen named %q found (see `peek devices`)", query)
	default:
		names := make([]string, len(hits))
		for i, h := range hits {
			names[i] = h.Name
		}
		return discovery.Device{}, fmt.Errorf("several screens found (%s): run `peek pair <name>`", strings.Join(names, ", "))
	}
}

func cmdShot(args []string) error {
	fs := flag.NewFlagSet("shot", flag.ExitOnError)
	out := fs.String("o", "screen.jpg", "output file")
	display := fs.Int("d", 0, "display index")
	format := fs.String("format", "", "jpeg or png (default: from -o extension)")
	maxEdge := fs.Int("max", 0, "downscale so the longest edge is at most this many pixels")
	crop := fs.String("crop", "", "crop x,y,w,h as fractions, e.g. 0.5,0,0.5,0.5")
	local := fs.Bool("local", false, "capture this computer instead (for testing)")
	pos := parse(fs, args)

	f := *format
	if f == "" {
		f = "jpeg"
		if strings.HasSuffix(strings.ToLower(*out), ".png") {
			f = "png"
		}
	}

	if *local {
		img, err := capture.Capture(*display)
		if err != nil {
			return err
		}
		o := capture.Options{MaxEdge: *maxEdge, Format: f}
		if *crop != "" {
			r, err := server.ParseCrop(*crop)
			if err != nil {
				return err
			}
			o.Crop = &r
		}
		data, _, size, err := capture.Encode(img, o)
		if err != nil {
			return err
		}
		fmt.Printf("Saved %s (%dx%d)\n", *out, size.X, size.Y)
		return os.WriteFile(*out, data, 0o600)
	}

	id, store, err := setup()
	if err != nil {
		return err
	}
	c := &client.Client{ID: id, Store: store}
	p, err := c.ResolveSharer(context.Background(), strings.Join(pos, " "))
	if err != nil {
		return err
	}
	shot, err := c.Capture(context.Background(), p, client.ShotRequest{Display: *display, MaxEdge: *maxEdge, Format: f, Crop: *crop})
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, shot.Data, 0o600); err != nil {
		return err
	}
	fmt.Printf("Saved %s (%dx%d from %s)\n", *out, shot.Width, shot.Height, p.Name)
	return nil
}

func cmdMCP(args []string) error {
	id, store, err := setup()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return mcpserver.Run(ctx, &client.Client{ID: id, Store: store}, version)
}

func cmdPaired(args []string) error {
	_, store, err := setup()
	if err != nil {
		return err
	}
	ps, err := store.List()
	if err != nil {
		return err
	}
	if len(ps) == 0 {
		fmt.Println("Nothing paired yet.")
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tOS\tRELATIONSHIP\tFINGERPRINT\tPAIRED")
	for _, p := range ps {
		rel := "can see this screen"
		if p.Role == identity.RoleSharer {
			rel = "screen you can see"
		}
		osName := p.OS
		if osName == "" {
			osName = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", p.Name, osName, rel, identity.Short(p.FP), p.PairedAt.Format("2006-01-02"))
	}
	return tw.Flush()
}

func cmdUnpair(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: peek unpair <device>")
	}
	_, store, err := setup()
	if err != nil {
		return err
	}
	removed, err := store.Remove(strings.Join(args, " "))
	if err != nil {
		return err
	}
	if len(removed) == 0 {
		return fmt.Errorf("no paired device matches %q (see `peek paired`)", strings.Join(args, " "))
	}
	for _, p := range removed {
		fmt.Printf("Forgot %s (%s).\n", p.Name, identity.Short(p.FP))
	}
	return nil
}

func cmdWhoami(args []string) error {
	id, _, err := setup()
	if err != nil {
		return err
	}
	dir, _ := identity.Dir()
	fmt.Printf("name:        %s\nfingerprint: %s\nconfig:      %s\n", id.Name, id.FP, dir)
	return nil
}
