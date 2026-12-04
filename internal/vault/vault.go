package vault

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sync"
)

// placeholderRe matches lakban HMAC placeholders: <<LAKBAN_<hmac8>_<idx>>>.
var placeholderRe = regexp.MustCompile(`<<LAKBAN_[0-9a-f]{8}_[0-9]+>>`)

// Vault issues per-process HMAC placeholders and creates request-scoped
// rehydration contexts when opt-in rehydration is enabled.
type Vault struct {
	rehydrate bool
	hmacKey   [32]byte
}

// New creates an ephemeral in-memory Vault. Rehydration is opt-in (default false).
func New(rehydrate bool) (*Vault, error) {
	v := &Vault{rehydrate: rehydrate}
	if _, err := rand.Read(v.hmacKey[:]); err != nil {
		return nil, fmt.Errorf("init vault hmac key: %w", err)
	}
	return v, nil
}

// RehydrateEnabled reports whether opt-in response rehydration is active.
func (v *Vault) RehydrateEnabled() bool {
	return v != nil && v.rehydrate
}

// NewScope creates a request-scoped token store. Tokens stored in one Scope
// are never visible to any other concurrent or subsequent Scope.
func (v *Vault) NewScope() *Scope {
	return &Scope{
		vault: v,
	}
}

func (v *Vault) formatPlaceholder(secret string, idx int) string {
	mac := hmac.New(sha256.New, v.hmacKey[:])
	mac.Write([]byte(secret))
	sum := mac.Sum(nil)
	return fmt.Sprintf("<<LAKBAN_%s_%d>>", hex.EncodeToString(sum[:4]), idx)
}

// Scope holds ephemeral placeholder-to-secret mappings for a single request.
type Scope struct {
	vault    *Vault
	mu       sync.RWMutex
	nextIdx  int
	bySecret map[string]string
	tokens   map[string]string
}

// VaultEnabled reports whether opt-in rehydration is active for this Scope.
func (s *Scope) VaultEnabled() bool {
	return s != nil && s.vault.RehydrateEnabled()
}

// Store returns a deterministic per-process HMAC placeholder for secret.
// When rehydrate is false, the secret is not retained in memory.
func (s *Scope) Store(secret string) string {
	s.mu.Lock()
	defer s.mu.Unlock()

	if existing, ok := s.bySecret[secret]; ok {
		return existing
	}
	s.nextIdx++
	ph := s.vault.formatPlaceholder(secret, s.nextIdx)

	if s.bySecret == nil {
		s.bySecret = make(map[string]string)
	}
	s.bySecret[secret] = ph

	if s.vault.rehydrate {
		if s.tokens == nil {
			s.tokens = make(map[string]string)
		}
		s.tokens[ph] = secret
	}
	return ph
}

// Rehydrate replaces placeholders belonging to this Scope with their original
// secrets. Unrelated literal tokens or tokens from other requests are untouched.
// Returns text unchanged when rehydration is disabled.
func (s *Scope) Rehydrate(text string) string {
	if s == nil || !s.vault.RehydrateEnabled() || text == "" {
		return text
	}
	s.mu.RLock()
	hasTokens := len(s.tokens) > 0
	s.mu.RUnlock()
	if !hasTokens {
		return text
	}

	return placeholderRe.ReplaceAllStringFunc(text, func(ph string) string {
		s.mu.RLock()
		secret, ok := s.tokens[ph]
		s.mu.RUnlock()
		if ok {
			return secret
		}
		return ph
	})
}

// Close clears all ephemeral secrets held by this Scope.
func (s *Scope) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	clear(s.bySecret)
	clear(s.tokens)
	s.bySecret = nil
	s.tokens = nil
	s.mu.Unlock()
}
