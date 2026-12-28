package generator

import (
	"context"
	"math/rand/v2"
	"strings"

	"github.com/k3bit/tg-username-checker/internal/model"
	"github.com/k3bit/tg-username-checker/internal/validator"
)

const (
	defaultVowels     = "aeiou"
	defaultConsonants = "bcdfghjklmnpqrstvwxyz"
	defaultDigits     = "0123456789"

	// Weighted pronounceable pools for the "brandable" style.
	// Common crisp consonants appear more often; awkward ones (j, x, y) rarely; q is omitted.
	brandableConsonants = "nnnnnrrrrrssssstttttllllmmmmddddkkkkvvvvppppbbbcccffggghhhwwzzjxy"
	brandableVowels     = "aaaaeeeeiiiioooouu"

	defaultCount     = 200
	maxGenerateCount = 5000
	maxUsernameLen   = 32
	minFreeLen       = 5
	minFragLen       = 4
	maxTotalAttempts = 100000
	maxStaleAttempts = 4000
)

type charPools struct {
	vowels      []byte
	consonants  []byte
	letters     []byte
	brandCons   []byte
	brandVowels []byte
	digits      []byte
	hasUnder    bool
}

type patternTokenKind uint8

const (
	tokLiteral patternTokenKind = iota
	tokConsonant
	tokVowel
	tokLetter
	tokDigit
	tokAlnum
)

type patternToken struct {
	kind patternTokenKind
	lit  byte
}

// Generate procedurally builds valid, unique Telegram usernames matching cfg.
// When cfg.SkipChecked is true and skipFn != nil, already-checked candidates
// are skipped and counted once in skippedChecked.
func Generate(cfg model.GeneratorConfig, skipFn func(string) bool) (usernames []string, skippedChecked int) {
	return GenerateContext(context.Background(), cfg, skipFn)
}

// GenerateContext behaves like Generate and stops cleanly if ctx is canceled.
func GenerateContext(ctx context.Context, cfg model.GeneratorConfig, skipFn func(string) bool) (usernames []string, skippedChecked int) {
	cfg.Normalize()

	prefix := strings.TrimPrefix(cfg.Prefix, "@")
	suffix := strings.TrimPrefix(cfg.Suffix, "@")

	style := cfg.Style
	if style != "cv" && style != "vc" && style != "mixed" && style != "brandable" {
		style = "cv"
	}

	count := cfg.Count
	if count > maxGenerateCount {
		count = maxGenerateCount
	}

	minLen := cfg.MinLen
	if minLen < minFragLen {
		minLen = minFragLen
	}
	if minLen > maxUsernameLen {
		minLen = maxUsernameLen
	}

	maxLen := cfg.MaxLen
	if maxLen <= 0 {
		maxLen = 6
	}
	if maxLen < minLen {
		maxLen = minLen
	}
	if maxLen > maxUsernameLen {
		maxLen = maxUsernameLen
	}

	// Validate prefix and suffix up front so invalid affixes fail fast.
	if !isValidAffixPrefix(prefix) || !isValidAffixSuffix(suffix) {
		return nil, 0
	}

	affixLen := len(prefix) + len(suffix)
	var pat []patternToken
	usePattern := cfg.Pattern != ""
	if usePattern {
		var ok bool
		pat, ok = compilePattern(strings.ToLower(cfg.Pattern), prefix, suffix, cfg.Include4Char)
		if !ok {
			return nil, 0
		}
		targetLen := affixLen + len(pat)
		minRequired := minFreeLen
		if cfg.Include4Char {
			minRequired = minFragLen
		}
		if targetLen < minRequired || targetLen > maxUsernameLen {
			return nil, 0
		}
		if len(pat) == 0 && !validator.Validate(prefix+suffix, cfg.Include4Char).Valid {
			return nil, 0
		}
	} else {
		if affixLen > maxLen {
			return nil, 0
		}
		if affixLen > minLen {
			minLen = affixLen
		}
		if affixLen == maxLen && !validator.Validate(prefix+suffix, cfg.Include4Char).Valid {
			return nil, 0
		}
	}

	pools := buildPools(cfg.Alphabet, cfg.IncludeDigits, cfg.IncludeUnderscore, style == "brandable")

	usernames = make([]string, 0, count)
	seen := make(map[string]struct{}, count)
	skippedSeen := make(map[string]struct{})

	maxAttempts := count * 60
	if maxAttempts < 2000 {
		maxAttempts = 2000
	}
	if maxAttempts > maxTotalAttempts {
		maxAttempts = maxTotalAttempts
	}

	stale := 0
	for attempt := 0; attempt < maxAttempts && len(usernames) < count && stale < maxStaleAttempts; attempt++ {
		if ctx != nil && ctx.Err() != nil {
			break
		}

		var cand string
		if usePattern {
			cand = buildFromPattern(prefix, suffix, pat, style, pools)
		} else {
			targetLen := minLen
			if maxLen > minLen {
				targetLen = minLen + rand.IntN(maxLen-minLen+1)
			}
			midLen := targetLen - affixLen
			cand = buildCandidate(prefix, suffix, midLen, style, cfg.IncludeDigits, cfg.IncludeUnderscore, pools)
		}

		vr := validator.Validate(cand, cfg.Include4Char)
		if !vr.Valid {
			stale++
			continue
		}
		u := vr.Username
		if _, dup := seen[u]; dup {
			stale++
			continue
		}
		if _, skipDup := skippedSeen[u]; skipDup {
			stale++
			continue
		}

		if cfg.SkipChecked && skipFn != nil && skipFn(u) {
			if ctx != nil && ctx.Err() != nil {
				break
			}
			skippedSeen[u] = struct{}{}
			skippedChecked++
			stale++
			continue
		}

		seen[u] = struct{}{}
		usernames = append(usernames, u)
		stale = 0
	}

	return usernames, skippedChecked
}

func isValidAffixPrefix(prefix string) bool {
	if prefix == "" {
		return true
	}
	if len(prefix) > maxUsernameLen {
		return false
	}
	if prefix[0] >= '0' && prefix[0] <= '9' || prefix[0] == '_' {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		c := prefix[i]
		if !isAllowedChar(c) {
			return false
		}
		if c == '_' && i > 0 && prefix[i-1] == '_' {
			return false
		}
	}
	return true
}

func isValidAffixSuffix(suffix string) bool {
	if suffix == "" {
		return true
	}
	if len(suffix) > maxUsernameLen {
		return false
	}
	if suffix[len(suffix)-1] == '_' {
		return false
	}
	for i := 0; i < len(suffix); i++ {
		c := suffix[i]
		if !isAllowedChar(c) {
			return false
		}
		if c == '_' && i > 0 && suffix[i-1] == '_' {
			return false
		}
	}
	return true
}

func isAllowedChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'
}

// compilePattern parses mask tokens:
//   - 'c': consonant
//   - 'v': vowel
//   - 'l': letter (a-z)
//   - 'd': digit (0-9)
//   - '?': alphanumeric (a-z, 0-9)
//   - '\<ch>': escaped literal character
//   - any other ASCII [a-z0-9_]: literal character
func compilePattern(raw, prefix, suffix string, include4Char bool) ([]patternToken, bool) {
	tokens := make([]patternToken, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if ch == '\\' {
			if i+1 >= len(raw) {
				return nil, false
			}
			i++
			lit := raw[i]
			if !isAllowedChar(lit) {
				return nil, false
			}
			tokens = append(tokens, patternToken{kind: tokLiteral, lit: lit})
			continue
		}
		switch ch {
		case 'c':
			tokens = append(tokens, patternToken{kind: tokConsonant})
		case 'v':
			tokens = append(tokens, patternToken{kind: tokVowel})
		case 'l':
			tokens = append(tokens, patternToken{kind: tokLetter})
		case 'd':
			tokens = append(tokens, patternToken{kind: tokDigit})
		case '?':
			tokens = append(tokens, patternToken{kind: tokAlnum})
		default:
			if !isAllowedChar(ch) {
				return nil, false
			}
			tokens = append(tokens, patternToken{kind: tokLiteral, lit: ch})
		}
	}

	if len(tokens) == 0 {
		return nil, false
	}

	// Early boundary checks to avoid wasting 4000 iterations on impossible masks.
	first := tokens[0]
	if prefix == "" {
		if first.kind == tokDigit {
			return nil, false
		}
		if first.kind == tokLiteral && ((first.lit >= '0' && first.lit <= '9') || first.lit == '_') {
			return nil, false
		}
	}
	if strings.HasSuffix(prefix, "_") && first.kind == tokLiteral && first.lit == '_' {
		return nil, false
	}

	last := tokens[len(tokens)-1]
	if suffix == "" && last.kind == tokLiteral && last.lit == '_' {
		return nil, false
	}
	if strings.HasPrefix(suffix, "_") && last.kind == tokLiteral && last.lit == '_' {
		return nil, false
	}

	for i := 1; i < len(tokens); i++ {
		if tokens[i-1].kind == tokLiteral && tokens[i-1].lit == '_' &&
			tokens[i].kind == tokLiteral && tokens[i].lit == '_' {
			return nil, false
		}
	}

	_ = include4Char
	return tokens, true
}

func buildFromPattern(prefix, suffix string, pat []patternToken, style string, pools charPools) string {
	buf := make([]byte, len(pat))
	cons := pools.consonants
	vowels := pools.vowels
	if style == "brandable" {
		if len(pools.brandCons) > 0 {
			cons = pools.brandCons
		}
		if len(pools.brandVowels) > 0 {
			vowels = pools.brandVowels
		}
	}
	digits := pools.digits
	if len(digits) == 0 {
		digits = []byte(defaultDigits)
	}

	for i, tok := range pat {
		switch tok.kind {
		case tokLiteral:
			buf[i] = tok.lit
		case tokConsonant:
			buf[i] = cons[rand.IntN(len(cons))]
		case tokVowel:
			buf[i] = vowels[rand.IntN(len(vowels))]
		case tokLetter:
			if style == "brandable" && len(pools.brandCons) > 0 && len(pools.brandVowels) > 0 {
				if rand.IntN(10) < 4 {
					buf[i] = pools.brandVowels[rand.IntN(len(pools.brandVowels))]
				} else {
					buf[i] = pools.brandCons[rand.IntN(len(pools.brandCons))]
				}
			} else {
				buf[i] = pools.letters[rand.IntN(len(pools.letters))]
			}
		case tokDigit:
			buf[i] = digits[rand.IntN(len(digits))]
		case tokAlnum:
			mustBeLetter := i == 0 && prefix == ""
			if !mustBeLetter && rand.IntN(4) == 0 {
				buf[i] = digits[rand.IntN(len(digits))]
			} else if style == "brandable" && len(pools.brandCons) > 0 && len(pools.brandVowels) > 0 {
				if rand.IntN(10) < 4 {
					buf[i] = pools.brandVowels[rand.IntN(len(pools.brandVowels))]
				} else {
					buf[i] = pools.brandCons[rand.IntN(len(pools.brandCons))]
				}
			} else {
				buf[i] = pools.letters[rand.IntN(len(pools.letters))]
			}
		}
	}
	return prefix + string(buf) + suffix
}

func buildPools(rawAlphabet string, includeDigits, includeUnderscore, brandable bool) charPools {
	p := charPools{}
	alpha := strings.ToLower(strings.TrimSpace(rawAlphabet))

	if alpha == "" {
		p.vowels = []byte(defaultVowels)
		p.consonants = []byte(defaultConsonants)
		p.letters = append(append([]byte(nil), p.vowels...), p.consonants...)
		if brandable {
			p.brandCons = []byte(brandableConsonants)
			p.brandVowels = []byte(brandableVowels)
		}
		if includeDigits {
			p.digits = []byte(defaultDigits)
		}
		p.hasUnder = includeUnderscore
		return p
	}

	seen := make(map[byte]struct{}, len(alpha))
	var letters []byte
	for i := 0; i < len(alpha); i++ {
		c := alpha[i]
		if _, ok := seen[c]; ok {
			continue
		}
		seen[c] = struct{}{}
		switch {
		case c >= 'a' && c <= 'z':
			letters = append(letters, c)
			if isVowel(c) {
				p.vowels = append(p.vowels, c)
			} else {
				p.consonants = append(p.consonants, c)
			}
		case c >= '0' && c <= '9':
			p.digits = append(p.digits, c)
		case c == '_':
			p.hasUnder = true
		}
	}

	// Ensure alternating generator always has non-empty vowel/consonant pools.
	if len(letters) > 0 {
		p.letters = letters
		if len(p.vowels) == 0 {
			p.vowels = append([]byte(nil), letters...)
		}
		if len(p.consonants) == 0 {
			p.consonants = append([]byte(nil), letters...)
		}
	} else {
		p.vowels = []byte(defaultVowels)
		p.consonants = []byte(defaultConsonants)
		p.letters = append(append([]byte(nil), p.vowels...), p.consonants...)
	}

	if brandable {
		p.brandCons = filterWeighted(brandableConsonants, p.consonants)
		p.brandVowels = filterWeighted(brandableVowels, p.vowels)
	}

	if includeDigits && len(p.digits) == 0 {
		p.digits = []byte(defaultDigits)
	}
	if includeUnderscore {
		p.hasUnder = true
	}
	return p
}

func filterWeighted(weighted string, allowed []byte) []byte {
	allow := make(map[byte]struct{}, len(allowed))
	for _, b := range allowed {
		allow[b] = struct{}{}
	}
	out := make([]byte, 0, len(weighted))
	for i := 0; i < len(weighted); i++ {
		if _, ok := allow[weighted[i]]; ok {
			out = append(out, weighted[i])
		}
	}
	if len(out) == 0 {
		return append([]byte(nil), allowed...)
	}
	return out
}

func isVowel(c byte) bool {
	return c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u'
}

func buildCandidate(
	prefix, suffix string,
	midLen int,
	style string,
	includeDigits, includeUnderscore bool,
	pools charPools,
) string {
	if midLen <= 0 {
		return prefix + suffix
	}

	startVowel := style == "vc"
	if style == "mixed" {
		startVowel = rand.IntN(2) == 1
	} else if style == "brandable" {
		// Brandable names start with a consonant ~75% of the time for crisp feel.
		startVowel = rand.IntN(4) == 0
	}

	cons := pools.consonants
	vowels := pools.vowels
	if style == "brandable" {
		if len(pools.brandCons) > 0 {
			cons = pools.brandCons
		}
		if len(pools.brandVowels) > 0 {
			vowels = pools.brandVowels
		}
	}

	buf := make([]byte, midLen)
	usedUnderscore := strings.Contains(prefix, "_") || strings.Contains(suffix, "_")

	// Pick at most one optional interior underscore position when enabled.
	underPos := -1
	if includeUnderscore && pools.hasUnder && !usedUnderscore && rand.IntN(4) == 0 {
		minPos := 0
		if prefix == "" {
			minPos = 1
		}
		maxPos := midLen - 1
		if suffix == "" {
			maxPos = midLen - 2
		}
		if maxPos >= minPos {
			underPos = minPos + rand.IntN(maxPos-minPos+1)
		}
	}

	prevVowel := !startVowel
	vowelStreak := 0
	for i := 0; i < midLen; i++ {
		if i == underPos {
			buf[i] = '_'
			prevVowel = false
			vowelStreak = 0
			continue
		}

		if includeDigits && len(pools.digits) > 0 && (i > 0 || prefix != "") && rand.IntN(6) == 0 {
			buf[i] = pools.digits[rand.IntN(len(pools.digits))]
			prevVowel = false
			vowelStreak = 0
			continue
		}

		var useVowel bool
		if style == "brandable" {
			if i == 0 {
				useVowel = startVowel
			} else if prevVowel {
				// Occasionally form smooth 2-vowel diphthongs (e.g., ia, io, ea), mostly return to consonant.
				useVowel = vowelStreak < 2 && rand.IntN(8) == 0
			} else {
				useVowel = true
			}
		} else {
			useVowel = startVowel
			if i%2 == 1 {
				useVowel = !startVowel
			}
		}

		if useVowel {
			buf[i] = vowels[rand.IntN(len(vowels))]
			vowelStreak++
		} else {
			buf[i] = cons[rand.IntN(len(cons))]
			vowelStreak = 0
		}
		prevVowel = useVowel
	}

	return prefix + string(buf) + suffix
}
