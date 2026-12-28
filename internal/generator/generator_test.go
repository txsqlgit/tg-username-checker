package generator

import (
	"context"
	"strings"
	"testing"

	"github.com/k3bit/tg-username-checker/internal/model"
	"github.com/k3bit/tg-username-checker/internal/validator"
)

func TestGenerate_DefaultsAndConstraints(t *testing.T) {
	cfg := model.GeneratorConfig{
		MinLen:            5,
		MaxLen:            8,
		Count:             100,
		Style:             "mixed",
		Prefix:            "ab",
		Suffix:            "z",
		IncludeDigits:     true,
		IncludeUnderscore: true,
		Include4Char:      false,
	}
	names, skipped := Generate(cfg, nil)
	if skipped != 0 {
		t.Fatalf("skipped = %d, want 0", skipped)
	}
	if len(names) != 100 {
		t.Fatalf("len(names) = %d, want 100", len(names))
	}
	seen := make(map[string]struct{}, len(names))
	for _, u := range names {
		if !strings.HasPrefix(u, "ab") || !strings.HasSuffix(u, "z") {
			t.Fatalf("username %q violates prefix/suffix", u)
		}
		if len(u) < 5 || len(u) > 8 {
			t.Fatalf("username %q length %d outside [5,8]", u, len(u))
		}
		if !validator.Validate(u, false).Valid {
			t.Fatalf("generated invalid username %q", u)
		}
		if _, dup := seen[u]; dup {
			t.Fatalf("duplicate username %q", u)
		}
		seen[u] = struct{}{}
	}
}

func TestGenerate_FourCharAndSkipFn(t *testing.T) {
	// Small alphabet so skipFn deterministically gets hit.
	checked := map[string]bool{
		"baba": true,
		"babe": true,
		"beba": true,
	}
	cfg := model.GeneratorConfig{
		MinLen:       4,
		MaxLen:       4,
		Count:        20,
		Style:        "cv",
		Alphabet:     "abem",
		Include4Char: true,
		SkipChecked:  true,
	}
	names, skipped := Generate(cfg, func(u string) bool {
		return checked[u]
	})
	if len(names) == 0 {
		t.Fatal("expected generated 4-char usernames")
	}
	if skipped == 0 {
		t.Fatal("expected skipFn to skip at least one already-checked username")
	}
	for _, u := range names {
		if len(u) != 4 {
			t.Fatalf("expected len 4, got %q", u)
		}
		if checked[u] {
			t.Fatalf("returned checked username %q", u)
		}
		vr := validator.Validate(u, true)
		if !vr.Valid || !vr.IsFourChar {
			t.Fatalf("expected valid 4-char username, got %+v", vr)
		}
	}
}

func TestGenerate_ExhaustedSpaceTerminates(t *testing.T) {
	// Only consonants/vowels that can form a tiny number of 4-char strings.
	cfg := model.GeneratorConfig{
		MinLen:       4,
		MaxLen:       4,
		Count:        500,
		Style:        "cv",
		Alphabet:     "ab",
		Include4Char: true,
	}
	names, _ := Generate(cfg, nil)
	if len(names) == 0 || len(names) > 16 {
		t.Fatalf("unexpected count for exhausted alphabet: %d (%v)", len(names), names)
	}
}

func TestGenerate_AffixLongerThanMaxReturnsEmpty(t *testing.T) {
	cfg := model.GeneratorConfig{
		MinLen: 5,
		MaxLen: 6,
		Prefix: "abcd",
		Suffix: "efg",
		Count:  10,
	}
	names, skipped := Generate(cfg, nil)
	if len(names) != 0 || skipped != 0 {
		t.Fatalf("expected empty result, got %v (skipped=%d)", names, skipped)
	}
}

func TestGenerate_ClampsCountAndMinLenWithout4Char(t *testing.T) {
	cfg := model.GeneratorConfig{
		MinLen:       4,
		MaxLen:       4,
		Count:        10,
		Include4Char: false,
	}
	names, _ := Generate(cfg, nil)
	if len(names) != 10 {
		t.Fatalf("len(names) = %d, want 10", len(names))
	}
	for _, u := range names {
		if len(u) < 5 {
			t.Fatalf("expected min length clamped to 5 when Include4Char=false, got %q", u)
		}
	}
}

func TestGenerate_BrandableWeightedConsonants(t *testing.T) {
	cfg := model.GeneratorConfig{
		MinLen: 5,
		MaxLen: 7,
		Count:  500,
		Style:  "brandable",
	}
	names, _ := Generate(cfg, nil)
	if len(names) != 500 {
		t.Fatalf("len(names) = %d, want 500", len(names))
	}
	var totalLetters, rareLetters, commonLetters int
	for _, u := range names {
		if !validator.Validate(u, false).Valid {
			t.Fatalf("invalid brandable username %q", u)
		}
		if strings.ContainsRune(u, 'q') {
			t.Fatalf("unexpected 'q' in brandable username %q", u)
		}
		for i := 0; i < len(u); i++ {
			c := u[i]
			totalLetters++
			switch c {
			case 'n', 'r', 's', 't', 'l', 'm':
				commonLetters++
			case 'j', 'x', 'y':
				rareLetters++
			}
		}
	}
	if commonLetters <= rareLetters*4 {
		t.Fatalf("expected brandable style to strongly favor common consonants: common=%d rare=%d total=%d",
			commonLetters, rareLetters, totalLetters)
	}
}

func TestGenerate_BrandableWithCustomAlphabet(t *testing.T) {
	cfg := model.GeneratorConfig{
		MinLen:   5,
		MaxLen:   6,
		Count:    20,
		Style:    "brandable",
		Alphabet: "abemnr",
	}
	names, _ := Generate(cfg, nil)
	if len(names) != 20 {
		t.Fatalf("len(names) = %d, want 20", len(names))
	}
	for _, u := range names {
		if !validator.Validate(u, false).Valid {
			t.Fatalf("invalid username %q", u)
		}
		for i := 0; i < len(u); i++ {
			if !strings.ContainsRune("abemnr", rune(u[i])) {
				t.Fatalf("username %q used char outside alphabet: %q", u, u[i])
			}
		}
	}
}

func TestGenerate_PatternMode(t *testing.T) {
	t.Run("cvcvc", func(t *testing.T) {
		names, _ := Generate(model.GeneratorConfig{Pattern: "cvcvc", Count: 50}, nil)
		if len(names) != 50 {
			t.Fatalf("len(names) = %d, want 50", len(names))
		}
		for _, u := range names {
			if len(u) != 5 || !validator.Validate(u, false).Valid {
				t.Fatalf("invalid cvcvc candidate %q", u)
			}
			for i := 0; i < 5; i++ {
				if (i%2 == 1) != isVowel(u[i]) {
					t.Fatalf("username %q violates cvcvc at index %d", u, i)
				}
			}
		}
	})

	t.Run("ton_cvc", func(t *testing.T) {
		names, _ := Generate(model.GeneratorConfig{Pattern: "ton_cvc", Count: 30}, nil)
		if len(names) != 30 {
			t.Fatalf("len(names) = %d, want 30", len(names))
		}
		for _, u := range names {
			if !strings.HasPrefix(u, "ton_") || len(u) != 7 {
				t.Fatalf("username %q violates ton_cvc", u)
			}
			if isVowel(u[4]) || !isVowel(u[5]) || isVowel(u[6]) {
				t.Fatalf("username %q suffix violates cvc", u)
			}
		}
	})

	t.Run("escaped literal and wildcards", func(t *testing.T) {
		names, _ := Generate(model.GeneratorConfig{Pattern: `??\dev`, Count: 30}, nil)
		if len(names) != 30 {
			t.Fatalf("len(names) = %d, want 30", len(names))
		}
		for _, u := range names {
			if len(u) != 5 || u[2] != 'd' || u[3] != 'e' || !isVowel(u[4]) {
				t.Fatalf("username %q violates ??\\dev", u)
			}
			if u[0] >= '0' && u[0] <= '9' {
				t.Fatalf("username %q starts with digit", u)
			}
		}
	})

	t.Run("strict digit wildcard", func(t *testing.T) {
		names, _ := Generate(model.GeneratorConfig{Pattern: "abddx", Count: 30}, nil)
		if len(names) != 30 {
			t.Fatalf("len(names) = %d, want 30", len(names))
		}
		for _, u := range names {
			if len(u) != 5 || !strings.HasPrefix(u, "ab") || u[4] != 'x' {
				t.Fatalf("username %q violates abddx", u)
			}
			if u[2] < '0' || u[2] > '9' || u[3] < '0' || u[3] > '9' {
				t.Fatalf("username %q digits invalid", u)
			}
		}
	})

	t.Run("pattern with prefix and suffix", func(t *testing.T) {
		names, _ := Generate(model.GeneratorConfig{Prefix: "go", Pattern: "dcv", Suffix: "z", Count: 20}, nil)
		if len(names) != 20 {
			t.Fatalf("len(names) = %d, want 20", len(names))
		}
		for _, u := range names {
			if len(u) != 6 || !strings.HasPrefix(u, "go") || !strings.HasSuffix(u, "z") {
				t.Fatalf("username %q violates go+dcv+z", u)
			}
		}
	})

	t.Run("invalid patterns fail fast", func(t *testing.T) {
		invalid := []model.GeneratorConfig{
			{Pattern: "dcvc", Count: 10},
			{Pattern: "_cvcv", Count: 10},
			{Pattern: "cvcv_", Count: 10},
			{Pattern: "c__cv", Count: 10},
			{Pattern: "cv-cv", Count: 10},
			{Pattern: `cvc\`, Count: 10},
			{Pattern: "cvcv", Include4Char: false, Count: 10},
			{Pattern: strings.Repeat("c", 33), Count: 10},
			{Prefix: "a_", Pattern: "_bc", Count: 10},
		}
		for _, cfg := range invalid {
			names, skipped := Generate(cfg, nil)
			if len(names) != 0 || skipped != 0 {
				t.Fatalf("expected empty for %+v, got %v (skipped=%d)", cfg, names, skipped)
			}
		}
	})
}

func TestGenerate_InvalidAffixesFailFast(t *testing.T) {
	cases := []model.GeneratorConfig{
		{MinLen: 5, MaxLen: 7, Prefix: "1bad", Count: 10},
		{MinLen: 5, MaxLen: 7, Prefix: "_bad", Count: 10},
		{MinLen: 5, MaxLen: 7, Prefix: "a__b", Count: 10},
		{MinLen: 5, MaxLen: 7, Prefix: "a-b", Count: 10},
		{MinLen: 5, MaxLen: 7, Suffix: "bad_", Count: 10},
		{MinLen: 5, MaxLen: 7, Suffix: "a__b", Count: 10},
		{MinLen: 5, MaxLen: 7, Suffix: "bad!", Count: 10},
		{MinLen: 5, MaxLen: 5, Prefix: "ab_", Suffix: "_c", Count: 10},
	}
	for _, cfg := range cases {
		names, skipped := Generate(cfg, nil)
		if len(names) != 0 || skipped != 0 {
			t.Fatalf("expected empty for %+v, got %v (skipped=%d)", cfg, names, skipped)
		}
	}
}

func TestGenerateContext_StopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	names, _ := GenerateContext(ctx, model.GeneratorConfig{
		MinLen:      5,
		MaxLen:      6,
		Count:       100,
		SkipChecked: true,
	}, func(string) bool {
		calls++
		if calls >= 3 {
			cancel()
		}
		return true
	})
	if len(names) != 0 {
		t.Fatalf("expected 0 generated when canceled, got %d", len(names))
	}
	if calls != 3 {
		t.Fatalf("expected skipFn to stop after 3 calls on cancel, got %d", calls)
	}
}
