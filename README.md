# peek

Let an AI agent on one computer **look at** (never control) the screen of another computer on the same network. Think Playwright for a whole desktop, minus the clicking.

- One binary for macOS, Linux and Windows.
- Pair once with a 6-digit code; after that only paired devices can capture.
- The shared computer logs and notifies on every screenshot. It has no endpoint that could send input, read files or run commands.
- Exposes an MCP server, so Claude Code (or any MCP client) gets a `look_at_screen` tool.

## Quick start

**1. On the computer whose screen should be visible (e.g. your PC):**
```sh
peek share
```
Leave it running. Ctrl+C stops sharing.

**2. On the computer running the agent (e.g. your laptop):**
```sh
peek devices              # lists screens found on the network
peek pair my-pc           # the PC shows a code; type it here
peek shot -o test.jpg     # check it works
claude mcp add peek -- /path/to/peek mcp
```
Now ask Claude things like "look at my screen, what's this error?"

## Per-OS notes

| OS | Notes |
|---|---|
| **Windows** | Run `peek share` from a normal terminal in your desktop session, not as a service or over SSH. Allow it on **Private networks** when the firewall asks. |
| **Fedora / Linux (Wayland)** | Captures go through the desktop's screenshot portal. GNOME asks once whether to allow it. All monitors arrive as one image (display 0). If pairing by name fails, open the port: `sudo firewall-cmd --add-port=47821/tcp --permanent && sudo firewall-cmd --reload`. |
| **Linux (X11)** | Direct capture; each monitor is a separate display. |
| **macOS** | Give your terminal **Screen Recording** permission (System Settings → Privacy & Security). Without it you only get the wallpaper and menu bar. |

If network discovery is blocked (VPN, guest Wi-Fi, firewall), pair by address: `peek pair -addr 192.168.1.20`.

## Commands

```
peek share [-port 47821] [-no-pair] [-no-notify]
peek devices
peek pair <device> | peek pair -addr <ip[:port]>
peek shot [device] [-o file.jpg|.png] [-d display] [-max px] [-crop x,y,w,h] [-local]
peek mcp
peek paired
peek unpair <device>
peek whoami
```
`PEEK_HOME` overrides the config directory and `PEEK_NAME` the device name.

## Using it with an AI agent (MCP)

`peek mcp` is a standard [Model Context Protocol](https://modelcontextprotocol.io) server over stdio. Register it with your agent on the **viewer** machine, the one you pair from. The agent starts it on demand; you don't run it yourself. Use the absolute path to the binary, and pair at least once first.

**Claude Code**
```sh
claude mcp add -s user peek -- /absolute/path/to/peek mcp   # -s user: available in every project
claude mcp get peek                                          # should say ✔ Connected
```
Restart any open Claude Code sessions to pick it up. To remove it: `claude mcp remove peek -s user`.

**Claude Desktop, Cursor and other clients that use an `mcpServers` JSON config**
(Claude Desktop: `~/Library/Application Support/Claude/claude_desktop_config.json` on macOS, `%APPDATA%\Claude\claude_desktop_config.json` on Windows. Cursor: `~/.cursor/mcp.json`.)
```json
{
  "mcpServers": {
    "peek": { "command": "/absolute/path/to/peek", "args": ["mcp"] }
  }
}
```

**VS Code (Copilot agent mode)**: `.vscode/mcp.json`
```json
{
  "servers": {
    "peek": { "type": "stdio", "command": "/absolute/path/to/peek", "args": ["mcp"] }
  }
}
```

On Windows, use the `.exe` path with escaped backslashes, e.g. `"C:\\Tools\\peek.exe"`.

**Your own agent:** any MCP client library can launch `peek mcp` as a subprocess and call the tools below. Without MCP, `peek shot -o file.jpg` is a scriptable fallback: it writes the image to a file and exits non-zero on failure.

**Using it:** just ask, e.g. "look at my screen", "what's this error on my PC?", "zoom into the top-right of my screen". The tool descriptions tell the agent to capture only when a question needs it, and the sharer notifies you on every capture.

**Troubleshooting:** if the agent says a screen is unreachable, check that `peek share` is running on the other computer and that `peek shot` works from a terminal on this one. The MCP server uses the same pairings (`peek paired`).

### MCP tools

- `list_screens`: paired screens, their OS, online status, displays. The `look_at_screen` description also names the paired screens, so the agent can match "my Windows install" to a device without an extra call.
- `look_at_screen {device?, display?, detail?: "normal"|"high", crop?: {x,y,w,h}}`: returns a screenshot. Without `device`, uses whichever paired screen is online (handy for a dual-boot PC paired once per OS), primary display, longest edge 1568px as JPEG. `crop` takes fractions of the screen, for zooming in on small text.

Both tools are marked read-only (`readOnlyHint`), so clients that auto-approve read-only tools won't prompt for them.

## Security model

- **Identity:** each device has an Ed25519 key and a self-signed certificate (`peek whoami`), stored in the user config dir with 0600 permissions.
- **Pairing:** CPace PAKE keyed by the 6-digit code and bound to both certificate fingerprints, with key-confirmation MACs. Each code allows one attempt and expires after 2 minutes, and only one pairing can be in progress at a time. An eavesdropper learns nothing, and a man-in-the-middle fails the check.
- **Brute-force protection:** pairing requests are spaced at least 3 seconds apart. After 3 failed attempts the sharer turns pairing off until `peek share` is restarted. Each attempt counts when the guess is sent, not on confirmation, so an attacker can't test a guess without it counting.
- **After pairing:** TLS 1.3 with mutual authentication and pinned certificates. The sharer re-reads `peers.json` on each request, so `peek unpair` takes effect immediately.
- **Scope:** local network only. There is no relay, cloud or account.
- **What leaves the machine:** screenshots go to the paired viewer, and from there to your AI provider. Hide secrets before asking the agent to look.

## Known gaps (v0)

- Sharing is on only while `peek share` runs in a terminal. There is no tray icon or pause switch yet.
- Binaries are unsigned: expect SmartScreen on Windows and Gatekeeper on macOS.
- Any device on the network can make a pairing code pop up, or hold the single pairing slot for 2 minutes. This is a nuisance, not access.
- On Wayland each capture briefly writes a file to `~/Pictures` (the portal's choice). It is deleted immediately, but a crash mid-capture could leave one behind.
- `grandcat/zeroconf` is unmaintained. Consider replacing it.
- Tested on macOS (viewer and sharer), Fedora on GNOME/Wayland (sharer) and Windows 11 with two monitors (sharer).

## Development

```sh
make test   # unit and end-to-end tests (pairing, pinning, revocation)
make dist   # cross-compile all platforms into dist/ (CGO_ENABLED=0)
```

## License

Copyright © 2026 Gary Leutheuser. All rights reserved.

The source is published for reference only. No license is granted to use, copy, modify or distribute it. Ask if you'd like to use it.
