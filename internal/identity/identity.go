// Package identity manages this device's long-term TLS identity and the list
// of devices it has paired with.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Dir returns the config directory. PEEK_HOME overrides it, which lets two
// identities coexist on one machine for testing.
func Dir() (string, error) {
	if d := os.Getenv("PEEK_HOME"); d != "" {
		return d, os.MkdirAll(d, 0o700)
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	d := filepath.Join(base, "peek")
	return d, os.MkdirAll(d, 0o700)
}

// Identity is this device's name and certificate.
type Identity struct {
	Name string
	Cert tls.Certificate
	FP   string // hex SHA-256 of the certificate DER
}

// Fingerprint returns the hex SHA-256 of a certificate's DER bytes.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// Short returns a human-friendly prefix of a fingerprint.
func Short(fp string) string {
	if len(fp) > 12 {
		return fp[:12]
	}
	return fp
}

// DefaultName is the device name advertised to others.
func DefaultName() string {
	if n := os.Getenv("PEEK_NAME"); n != "" {
		return n
	}
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "peek-device"
	}
	return strings.TrimSuffix(h, ".local")
}

// Load returns the identity in dir, creating it on first use.
func Load(dir string) (*Identity, error) {
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if _, err := os.Stat(certPath); errors.Is(err, os.ErrNotExist) {
		if err := generate(certPath, keyPath); err != nil {
			return nil, fmt.Errorf("create identity: %w", err)
		}
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load identity: %w", err)
	}
	return &Identity{Name: DefaultName(), Cert: cert, FP: Fingerprint(cert.Certificate[0])}, nil
}

func generate(certPath, keyPath string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "peek device"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(30, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
}

// Role says what a paired peer is to us.
type Role string

const (
	RoleSharer Role = "sharer" // we may look at its screen
	RoleViewer Role = "viewer" // it may look at our screen
)

// Peer is a paired device.
type Peer struct {
	Name     string    `json:"name"`
	FP       string    `json:"fingerprint"`
	Role     Role      `json:"role"`
	LastAddr string    `json:"last_addr,omitempty"`
	PairedAt time.Time `json:"paired_at"`
}

// Store persists peers in peers.json. It re-reads the file on every query so
// that `peek unpair` takes effect immediately in a running `peek share`.
type Store struct {
	path string
	mu   sync.Mutex
}

func NewStore(dir string) *Store { return &Store{path: filepath.Join(dir, "peers.json")} }

func (s *Store) load() ([]Peer, error) {
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ps []Peer
	if err := json.Unmarshal(b, &ps); err != nil {
		return nil, fmt.Errorf("parse %s: %w", s.path, err)
	}
	return ps, nil
}

func (s *Store) save(ps []Peer) error {
	sort.Slice(ps, func(i, j int) bool { return ps[i].Name < ps[j].Name })
	b, _ := json.MarshalIndent(ps, "", "  ")
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// List returns all peers.
func (s *Store) List() ([]Peer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

// Get returns the peer with this fingerprint and role.
func (s *Store) Get(fp string, role Role) (Peer, bool) {
	ps, err := s.List()
	if err != nil {
		return Peer{}, false
	}
	for _, p := range ps {
		if p.FP == fp && p.Role == role {
			return p, true
		}
	}
	return Peer{}, false
}

// Put adds or replaces a peer (keyed by fingerprint and role).
func (s *Store) Put(p Peer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ps, err := s.load()
	if err != nil {
		return err
	}
	out := ps[:0]
	for _, q := range ps {
		if !(q.FP == p.FP && q.Role == p.Role) {
			out = append(out, q)
		}
	}
	return s.save(append(out, p))
}

// Remove deletes all peers matching query (name or fingerprint prefix) and
// returns them.
func (s *Store) Remove(query string) ([]Peer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ps, err := s.load()
	if err != nil {
		return nil, err
	}
	var kept, removed []Peer
	for _, p := range ps {
		if Matches(p, query) {
			removed = append(removed, p)
		} else {
			kept = append(kept, p)
		}
	}
	if len(removed) == 0 {
		return nil, nil
	}
	return removed, s.save(kept)
}

// Matches reports whether query names this peer (case-insensitive name, or
// fingerprint prefix of at least 6 chars).
func Matches(p Peer, query string) bool {
	q := strings.ToLower(strings.TrimSpace(query))
	return strings.EqualFold(p.Name, q) || (len(q) >= 6 && strings.HasPrefix(p.FP, q))
}

// FindSharer resolves a query to one paired sharer. An empty query works when
// exactly one sharer is paired.
func (s *Store) FindSharer(query string) (Peer, error) {
	ps, err := s.List()
	if err != nil {
		return Peer{}, err
	}
	var hits []Peer
	for _, p := range ps {
		if p.Role == RoleSharer && (query == "" || Matches(p, query)) {
			hits = append(hits, p)
		}
	}
	switch {
	case len(hits) == 1:
		return hits[0], nil
	case len(hits) == 0 && query == "":
		return Peer{}, errors.New("no paired screens yet: run `peek pair <device>`")
	case len(hits) == 0:
		return Peer{}, fmt.Errorf("no paired screen named %q", query)
	default:
		names := make([]string, len(hits))
		for i, h := range hits {
			names[i] = h.Name
		}
		return Peer{}, fmt.Errorf("several paired screens (%s): say which one", strings.Join(names, ", "))
	}
}
