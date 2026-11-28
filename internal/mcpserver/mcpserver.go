// Package mcpserver exposes paired screens to an AI agent (e.g. Claude Code)
// as MCP tools over stdio. The tools only look; nothing here can control the
// other machine.
package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/GaryLeutheuser/peek/internal/capture"
	"github.com/GaryLeutheuser/peek/internal/client"
	"github.com/GaryLeutheuser/peek/internal/identity"
)

const lookDesc = `Take a screenshot of the user's other computer (a paired screen) and see what is on it.
Use this when the user's request refers to something on that machine: "look at my screen", "what does this error mean", "what am I looking at", "check my other computer", or when you need to see it to answer.
Do not call it repeatedly or to monitor; take one screenshot per question unless you need to zoom. Each capture notifies the user.
To read small text, call again with crop (fractions of the screen, e.g. {"x":0.5,"y":0,"w":0.5,"h":0.5} for the top-right quarter).
This is read-only: you cannot click or type on that machine.`

// osNames turns advertised OS ids into what users call them.
var osNames = map[string]string{"windows": "Windows", "linux": "Linux", "darwin": "macOS"}

// describeScreens returns the tool-description suffix naming the paired
// screens, so the agent can map "my Windows install" or "my PC" to a device
// without an extra call. Computed at startup; list_screens is always current.
func describeScreens(peers []identity.Peer) string {
	var items []string
	for _, p := range peers {
		if p.Role != identity.RoleSharer {
			continue
		}
		item := p.Name
		if os := osNames[p.OS]; os != "" {
			item += " (" + os + ")"
		}
		items = append(items, item)
	}
	switch len(items) {
	case 0:
		return "\nNo screens are paired yet."
	case 1:
		return "\nPaired screen: " + items[0] + "."
	default:
		return "\nPaired screens: " + strings.Join(items, ", ") +
			". Omit device to use whichever one is online (often only one is, e.g. different OSes on the same dual-boot PC); pass device to choose when the user names a machine or OS."
	}
}

type Crop struct {
	X float64 `json:"x" jsonschema:"left edge, 0..1"`
	Y float64 `json:"y" jsonschema:"top edge, 0..1"`
	W float64 `json:"w" jsonschema:"width, 0..1"`
	H float64 `json:"h" jsonschema:"height, 0..1"`
}

type LookInput struct {
	Device  string `json:"device,omitempty" jsonschema:"paired screen name; omit to use the one that is online"`
	Display int    `json:"display,omitempty" jsonschema:"display index from list_screens; 0 is primary"`
	Detail  string `json:"detail,omitempty" jsonschema:"normal (default) or high for more pixels"`
	Crop    *Crop  `json:"crop,omitempty" jsonschema:"zoom into a region, in fractions of the full screen"`
}

// Run serves MCP over stdio until the client disconnects.
func Run(ctx context.Context, c *client.Client, version string) error {
	peers, _ := c.Store.List()
	s := mcp.NewServer(&mcp.Implementation{Name: "peek", Title: "Peek: look at paired screens", Version: version}, nil)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "list_screens",
		Description: "List the user's paired screens (other computers you can look at), their OS, whether each is online, and its displays.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		return listScreens(ctx, c)
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "look_at_screen",
		Description: lookDesc + describeScreens(peers),
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in LookInput) (*mcp.CallToolResult, any, error) {
		return look(ctx, c, in)
	})

	return s.Run(ctx, &mcp.StdioTransport{})
}

func text(s string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: s}}}
}

func listScreens(ctx context.Context, c *client.Client) (*mcp.CallToolResult, any, error) {
	peers, err := c.Store.Sharers("")
	if err != nil {
		return nil, nil, err
	}
	if len(peers) == 0 {
		return text("No screens are paired. The user can pair one by running `peek share` on the other computer and `peek pair <name>` here."), nil, nil
	}
	// Check all screens in parallel: on a dual-boot PC one is always offline,
	// and waiting for it serially would add seconds.
	type result struct {
		ds  []capture.Display
		err error
	}
	results := make([]result, len(peers))
	var wg sync.WaitGroup
	for i, p := range peers {
		wg.Go(func() {
			ds, err := c.Displays(ctx, p)
			results[i] = result{ds, err}
		})
	}
	wg.Wait()

	var b strings.Builder
	for i, p := range peers {
		label := p.Name
		if os := osNames[p.OS]; os != "" {
			label += " (" + os + ")"
		}
		ds, err := results[i].ds, results[i].err
		if err != nil {
			var off *client.OfflineError
			if errors.As(err, &off) {
				fmt.Fprintf(&b, "- %s: offline\n", label)
			} else {
				fmt.Fprintf(&b, "- %s: error: %v\n", label, err)
			}
			continue
		}
		fmt.Fprintf(&b, "- %s: online\n", label)
		for _, d := range ds {
			size := ""
			if d.Width > 0 {
				size = fmt.Sprintf(" %dx%d", d.Width, d.Height)
			}
			fmt.Fprintf(&b, "    display %d: %s%s\n", d.Index, d.Name, size)
		}
	}
	return text(b.String()), nil, nil
}

func look(ctx context.Context, c *client.Client, in LookInput) (*mcp.CallToolResult, any, error) {
	p, err := c.ResolveSharer(ctx, in.Device)
	if err != nil {
		return nil, nil, err
	}
	req := client.ShotRequest{Display: in.Display, MaxEdge: 1568, Format: "jpeg", Quality: 80}
	if in.Detail == "high" {
		req.MaxEdge, req.Quality = 2400, 90
	}
	if in.Crop != nil {
		req.Crop = fmt.Sprintf("%g,%g,%g,%g", in.Crop.X, in.Crop.Y, in.Crop.W, in.Crop.H)
	}
	shot, err := c.Capture(ctx, p, req)
	if err != nil {
		return nil, nil, err
	}
	what := "full screen"
	if in.Crop != nil {
		what = "crop " + req.Crop
	}
	caption := fmt.Sprintf("Screenshot of %s, display %d (%s), taken %s. Image %dx%d, from a %dx%d capture.",
		shot.Device, shot.Display, what, shot.TakenAt.Format(time.TimeOnly), shot.Width, shot.Height, shot.SourceW, shot.SourceH)
	return &mcp.CallToolResult{Content: []mcp.Content{
		&mcp.TextContent{Text: caption},
		&mcp.ImageContent{Data: shot.Data, MIMEType: shot.MIME},
	}}, nil, nil
}
