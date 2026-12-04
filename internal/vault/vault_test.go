package vault

import (
	"regexp"
	"sync"
	"testing"
)

var phFormatRe = regexp.MustCompile(`^<<LAKBAN_[0-9a-f]{8}_[0-9]+>>$`)

func TestVaultRehydrateDisabledByDefault(t *testing.T) {
	v, err := New(false)
	if err != nil {
		t.Fatalf("New(false): %v", err)
	}
	if v.RehydrateEnabled() {
		t.Fatal("expected RehydrateEnabled() == false")
	}

	sc := v.NewScope()
	defer sc.Close()

	secret := "sk-proj-synthetic-secret-value-123456"
	ph := sc.Store(secret)
	if !phFormatRe.MatchString(ph) {
		t.Fatalf("placeholder %q does not match expected format", ph)
	}
	if len(sc.tokens) != 0 {
		t.Fatalf("expected no secrets retained when rehydrate=false, got %d", len(sc.tokens))
	}

	out := sc.Rehydrate("reply with " + ph)
	if out != "reply with "+ph {
		t.Fatalf("expected Rehydrate to be a no-op when disabled, got %q", out)
	}
}

func TestVaultScopedRehydrationAndLiteralSafety(t *testing.T) {
	v, err := New(true)
	if err != nil {
		t.Fatalf("New(true): %v", err)
	}

	sc1 := v.NewScope()
	defer sc1.Close()
	sc2 := v.NewScope()
	defer sc2.Close()

	secret1 := "sk-proj-request-one-secret-1111111111"
	secret2 := "sk-proj-request-two-secret-2222222222"

	ph1 := sc1.Store(secret1)
	ph1Repeat := sc1.Store(secret1)
	if ph1 != ph1Repeat {
		t.Fatalf("expected same placeholder for repeated secret in same scope: %q vs %q", ph1, ph1Repeat)
	}
	ph2 := sc2.Store(secret2)

	// Unrelated literal token that looks like a placeholder must remain untouched.
	literal := "<<LAKBAN_deadbeef_99>>"

	// Request 1 must rehydrate ph1, but NOT ph2 (from request 2) or literal.
	in1 := "use " + ph1 + " and " + ph2 + " and " + literal
	got1 := sc1.Rehydrate(in1)
	want1 := "use " + secret1 + " and " + ph2 + " and " + literal
	if got1 != want1 {
		t.Fatalf("sc1.Rehydrate =\n  %q\nwant:\n  %q", got1, want1)
	}

	// Request 2 must rehydrate ph2, but NOT ph1.
	in2 := "use " + ph1 + " and " + ph2
	got2 := sc2.Rehydrate(in2)
	want2 := "use " + ph1 + " and " + secret2
	if got2 != want2 {
		t.Fatalf("sc2.Rehydrate =\n  %q\nwant:\n  %q", got2, want2)
	}

	// Same secret in another scope produces the same HMAC prefix (per-process deterministic).
	sc3 := v.NewScope()
	defer sc3.Close()
	ph1InSc3 := sc3.Store(secret1)
	if ph1[:17] != ph1InSc3[:17] {
		t.Fatalf("expected deterministic per-process HMAC prefix: %q vs %q", ph1, ph1InSc3)
	}

	sc1.Close()
	if gotAfterClose := sc1.Rehydrate(ph1); gotAfterClose != ph1 {
		t.Fatalf("expected closed scope not to rehydrate, got %q", gotAfterClose)
	}
}

func TestVaultConcurrentScopes(t *testing.T) {
	v, err := New(true)
	if err != nil {
		t.Fatalf("New(true): %v", err)
	}

	const n = 32
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(id int) {
			defer wg.Done()
			sc := v.NewScope()
			defer sc.Close()
			secret := "sk-proj-concurrent-" + string(rune('A'+id%26)) + "-0000000000000000"
			ph := sc.Store(secret)
			got := sc.Rehydrate("val=" + ph)
			if got != "val="+secret {
				t.Errorf("goroutine %d: got %q, want %q", id, got, "val="+secret)
			}
		}(i)
	}
	wg.Wait()
}
