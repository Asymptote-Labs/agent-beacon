package asymptoteobserve

import (
	"container/list"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"
)

// Entity labels used in de-identification placeholders ([PERSON_1], [ORG_2], ...).
const (
	DeidentifyLabelPerson  = "PERSON"
	DeidentifyLabelOrg     = "ORG"
	DeidentifyLabelEmail   = "EMAIL"
	DeidentifyLabelPhone   = "PHONE"
	DeidentifyLabelAddress = "ADDRESS"
	DeidentifyLabelID      = "ID"
	DeidentifyLabelCard    = "CARD"
	DeidentifyLabelAmount  = "AMOUNT"
)

// DeidentifySidecarFileName is the readable sidecar file written beside config.json
// when de-identification is enabled so unprivileged writers (hooks, CLI, beacon share)
// can load non-secret de-identification settings even when config.json is root-only (e.g. when
// it holds Splunk or Falcon HEC credentials). It never holds destination credentials or
// the local placeholder key.
const DeidentifySidecarFileName = "deidentify.json"

// DeidentifyKeyFileName is the secret key file written beside config.json (0600 root-only in
// system mode, 0600 user-only in user mode) holding the 64-hex-char local HMAC key used for
// deterministic cross-process placeholders and non-oracle content digests. Kept separate from
// deidentify.json so ordinary local accounts on a system install cannot read the key to mount
// a dictionary attack against runtime.jsonl.
const DeidentifyKeyFileName = "deidentify-key"

const (
	defaultMaxDeidentifySessions         = 512
	defaultMaxDeidentifyEntitiesPerSess  = 512
	defaultMaxDeidentifyCustomRules      = 256
	defaultMaxDeidentifyPatternBytes     = 1024
	defaultMaxDeidentifySessionRecallLen = 128
	deidentifyKeyBytes                   = 32
)

// DeidentifyConfig configures local de-identification of personal and business data
// before retained content is written to disk or forwarded.
type DeidentifyConfig struct {
	Enabled        bool                `json:"enabled,omitempty"`
	CustomTerms    []DeidentifyTerm    `json:"custom_terms,omitempty"`
	CustomPatterns []DeidentifyPattern `json:"custom_patterns,omitempty"`
	// PlaceholderKey is an optional 64-hex-char (32-byte) local secret used to derive
	// deterministic, collision-free, cross-process placeholders ([PERSON_a1b2c3d4]) and
	// non-oracle prompt dedupe hashes ("hmac:...") without writing any entity-to-placeholder
	// mapping to disk. Generated automatically in deidentify.json by endpoint config Save;
	// never forwarded or uploaded.
	PlaceholderKey string `json:"placeholder_key,omitempty"`
}

// DeidentifyTerm names an exact case-insensitive term (such as an internal project,
// client, or customer name) to replace with a session-stable placeholder under Label.
type DeidentifyTerm struct {
	Label string `json:"label"`
	Term  string `json:"term"`
}

// DeidentifyPattern names a regular expression whose matches are replaced with a
// session-stable placeholder under Label.
type DeidentifyPattern struct {
	Label   string `json:"label"`
	Pattern string `json:"pattern"`
}

var deidentifyLabelRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,31}$`)

// DeidentifySidecarPath returns the non-secret sidecar path (deidentify.json) beside configPath.
func DeidentifySidecarPath(configPath string) string {
	configPath = strings.TrimSpace(configPath)
	if configPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(configPath), DeidentifySidecarFileName)
}

// DeidentifyKeyPath returns the secret key file path (deidentify-key) beside configPath.
func DeidentifyKeyPath(configPath string) string {
	configPath = strings.TrimSpace(configPath)
	if configPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(configPath), DeidentifyKeyFileName)
}

// readDeidentifyKeyFile reads a trimmed hex placeholder key from path, returning "" when
// missing, unreadable (e.g. EACCES for an unprivileged user on system mode), or invalid.
func readDeidentifyKeyFile(path string) string {
	if path == "" {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	raw := strings.TrimSpace(string(data))
	if _, err := parseDeidentifyKey(raw); err != nil {
		return ""
	}
	return raw
}

// GenerateDeidentifyKey mints a fresh 32-byte local secret encoded as 64 lowercase hex digits.
func GenerateDeidentifyKey() (string, error) {
	buf := make([]byte, deidentifyKeyBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate deidentify key: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// parseDeidentifyKey validates and decodes a hex-encoded placeholder key.
func parseDeidentifyKey(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	decoded, err := hex.DecodeString(trimmed)
	if err != nil || len(decoded) < 16 {
		return nil, errors.New("deidentify placeholder_key must be at least 32 hex characters")
	}
	return decoded, nil
}

// NormalizeDeidentifyLabel validates and uppercases an entity label (for example "project" -> "PROJECT").
func NormalizeDeidentifyLabel(label string) (string, error) {
	trimmed := strings.TrimSpace(label)
	if trimmed == "" {
		return "", errors.New("deidentify label must not be empty")
	}
	if !deidentifyLabelRe.MatchString(trimmed) {
		return "", fmt.Errorf("deidentify label %q must start with a letter and contain only letters, digits, or underscores (max 32 chars)", label)
	}
	return strings.ToUpper(trimmed), nil
}

// Validate checks that c's custom terms, patterns, and optional placeholder key are well-formed
// and within safety bounds.
func (c DeidentifyConfig) Validate() error {
	if _, err := parseDeidentifyKey(c.PlaceholderKey); err != nil {
		return err
	}
	if len(c.CustomTerms) > defaultMaxDeidentifyCustomRules {
		return fmt.Errorf("deidentify custom_terms exceeds limit of %d", defaultMaxDeidentifyCustomRules)
	}
	if len(c.CustomPatterns) > defaultMaxDeidentifyCustomRules {
		return fmt.Errorf("deidentify custom_patterns exceeds limit of %d", defaultMaxDeidentifyCustomRules)
	}
	for i, term := range c.CustomTerms {
		if _, err := NormalizeDeidentifyLabel(term.Label); err != nil {
			return fmt.Errorf("custom_terms[%d]: %w", i, err)
		}
		if strings.TrimSpace(term.Term) == "" {
			return fmt.Errorf("custom_terms[%d]: term must not be empty", i)
		}
	}
	for i, pat := range c.CustomPatterns {
		if _, err := NormalizeDeidentifyLabel(pat.Label); err != nil {
			return fmt.Errorf("custom_patterns[%d]: %w", i, err)
		}
		if strings.TrimSpace(pat.Pattern) == "" {
			return fmt.Errorf("custom_patterns[%d]: pattern must not be empty", i)
		}
		if len(pat.Pattern) > defaultMaxDeidentifyPatternBytes {
			return fmt.Errorf("custom_patterns[%d]: pattern exceeds %d bytes", i, defaultMaxDeidentifyPatternBytes)
		}
		if _, err := regexp.Compile(pat.Pattern); err != nil {
			return fmt.Errorf("custom_patterns[%d]: invalid regexp: %w", i, err)
		}
	}
	return nil
}

func parseDeidentifyFileBytes(data []byte) (DeidentifyConfig, error) {
	var wrapper struct {
		Deidentify *DeidentifyConfig `json:"deidentify"`
	}
	if err := json.Unmarshal(data, &wrapper); err != nil {
		return DeidentifyConfig{}, err
	}
	if wrapper.Deidentify != nil {
		return *wrapper.Deidentify, nil
	}
	var cfg DeidentifyConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return DeidentifyConfig{}, err
	}
	return cfg, nil
}

// LoadDeidentifyConfig reads a DeidentifyConfig from path. It accepts either an endpoint
// config.json (reading its top-level "deidentify" object) or a standalone JSON file containing
// DeidentifyConfig directly. Returns (zero, false, nil) when the file does not exist or
// de-identification is not enabled.
func LoadDeidentifyConfig(path string) (DeidentifyConfig, bool, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return DeidentifyConfig{}, false, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DeidentifyConfig{}, false, nil
		}
		return DeidentifyConfig{}, false, err
	}
	cfg, err := parseDeidentifyFileBytes(data)
	if err != nil {
		return DeidentifyConfig{}, false, err
	}
	if !cfg.Enabled {
		return DeidentifyConfig{}, false, nil
	}
	if err := cfg.Validate(); err != nil {
		return DeidentifyConfig{}, false, err
	}
	return cfg, true, nil
}

// LoadDeidentifyConfigForReader loads de-identification settings for an endpoint config path,
// falling back to the readable sidecar file (deidentify.json beside configPath) when configPath
// is absent or unreadable (for example, a root-only system config.json holding HEC tokens).
// When de-identification is enabled and no placeholder_key is set inline, it attempts to read the
// restricted deidentify-key file beside configPath (succeeding for privileged/user-owned writers
// and silently remaining unkeyed for unprivileged users on a system install).
func LoadDeidentifyConfigForReader(configPath string) (DeidentifyConfig, bool, error) {
	configPath = strings.TrimSpace(configPath)
	if configPath == "" {
		return DeidentifyConfig{}, false, nil
	}
	sidecar := DeidentifySidecarPath(configPath)
	keyPath := DeidentifyKeyPath(configPath)
	mergeKey := func(cfg *DeidentifyConfig) {
		if cfg.PlaceholderKey != "" {
			return
		}
		if k := readDeidentifyKeyFile(keyPath); k != "" {
			cfg.PlaceholderKey = k
			return
		}
		// Legacy compatibility: if a sidecar carries placeholder_key and no separate key file exists.
		if sidecar != "" && sidecar != configPath {
			if scData, scErr := os.ReadFile(sidecar); scErr == nil {
				if scCfg, scParseErr := parseDeidentifyFileBytes(scData); scParseErr == nil && scCfg.PlaceholderKey != "" {
					cfg.PlaceholderKey = scCfg.PlaceholderKey
				}
			}
		}
	}

	data, err := os.ReadFile(configPath)
	if err == nil {
		cfg, parseErr := parseDeidentifyFileBytes(data)
		if parseErr != nil {
			if sidecar != "" && sidecar != configPath {
				if scCfg, scEnabled, scErr := LoadDeidentifyConfig(sidecar); scErr == nil && scEnabled {
					mergeKey(&scCfg)
					return scCfg, true, nil
				}
			}
			return DeidentifyConfig{}, false, parseErr
		}
		if !cfg.Enabled {
			return DeidentifyConfig{}, false, nil
		}
		mergeKey(&cfg)
		if err := cfg.Validate(); err != nil {
			return cfg, true, err
		}
		return cfg, true, nil
	}

	// configPath could not be read (e.g. ENOENT or EACCES on root-only system config.json).
	// Consult the readable non-secret sidecar beside it.
	if sidecar != "" && sidecar != configPath {
		scData, scErr := os.ReadFile(sidecar)
		if scErr == nil {
			scCfg, parseErr := parseDeidentifyFileBytes(scData)
			if parseErr != nil {
				return DeidentifyConfig{}, true, parseErr
			}
			if !scCfg.Enabled {
				return DeidentifyConfig{}, false, nil
			}
			mergeKey(&scCfg)
			if valErr := scCfg.Validate(); valErr != nil {
				return scCfg, true, valErr
			}
			return scCfg, true, nil
		}
		if !errors.Is(scErr, os.ErrNotExist) {
			return DeidentifyConfig{}, true, scErr
		}
	}
	if errors.Is(err, os.ErrNotExist) {
		return DeidentifyConfig{}, false, nil
	}
	return DeidentifyConfig{}, false, nil
}

type compiledCustomTerm struct {
	label string
	re    *regexp.Regexp
}

type compiledCustomPattern struct {
	label string
	re    *regexp.Regexp
}

type deidentifyRecallEntry struct {
	label       string
	canonical   string
	placeholder string
	re          *regexp.Regexp
}

type deidentifySessionState struct {
	key        string
	elem       *list.Element
	mapping    map[string]string // "LABEL\x00canonical" -> "[LABEL_N]" or "[LABEL_xxxxxxxx]"
	counts     map[string]int    // "LABEL" -> highest assigned N
	recall     []deidentifyRecallEntry
	recallSeen map[string]bool // "LABEL\x00canonical"
}

// Deidentifier detects personal and business entities locally and replaces them with
// session-stable placeholders ([PERSON_1], [ORG_1], ... or keyed [PERSON_a1b2c3d4] when
// configured with a local PlaceholderKey for cross-process consistency).
//
// The entity-to-placeholder mapping is held strictly in memory with bounded LRU eviction
// and is never written to disk or forwarded. Deidentifier is safe for concurrent use.
type Deidentifier struct {
	customTerms    []compiledCustomTerm
	customPatterns []compiledCustomPattern
	hmacKey        []byte
	ephemeralKey   bool
	maxSessions    int
	maxEntities    int

	mu       sync.Mutex
	sessions map[string]*deidentifySessionState
	lru      *list.List // front = most recently used
}

// NewDeidentifier constructs a Deidentifier from cfg. It returns (nil, nil) when cfg.Enabled is false.
func NewDeidentifier(cfg DeidentifyConfig) (*Deidentifier, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	hmacKey, err := parseDeidentifyKey(cfg.PlaceholderKey)
	if err != nil {
		return nil, err
	}
	terms := make([]DeidentifyTerm, len(cfg.CustomTerms))
	copy(terms, cfg.CustomTerms)
	// Match longer custom terms first so "Acme Corp" takes precedence over "Acme".
	sort.SliceStable(terms, func(i, j int) bool {
		return len(strings.TrimSpace(terms[i].Term)) > len(strings.TrimSpace(terms[j].Term))
	})
	compiledTerms := make([]compiledCustomTerm, 0, len(terms))
	for _, t := range terms {
		label, _ := NormalizeDeidentifyLabel(t.Label)
		raw := strings.TrimSpace(t.Term)
		expr := buildTermPattern(raw)
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, fmt.Errorf("compile custom term %q: %w", raw, err)
		}
		compiledTerms = append(compiledTerms, compiledCustomTerm{label: label, re: re})
	}
	compiledPatterns := make([]compiledCustomPattern, 0, len(cfg.CustomPatterns))
	for _, p := range cfg.CustomPatterns {
		label, _ := NormalizeDeidentifyLabel(p.Label)
		re, err := regexp.Compile(p.Pattern)
		if err != nil {
			return nil, fmt.Errorf("compile custom pattern %q: %w", p.Pattern, err)
		}
		compiledPatterns = append(compiledPatterns, compiledCustomPattern{label: label, re: re})
	}
	return &Deidentifier{
		customTerms:    compiledTerms,
		customPatterns: compiledPatterns,
		hmacKey:        hmacKey,
		maxSessions:    defaultMaxDeidentifySessions,
		maxEntities:    defaultMaxDeidentifyEntitiesPerSess,
		sessions:       make(map[string]*deidentifySessionState),
		lru:            list.New(),
	}, nil
}

// WithEphemeralKey returns a shallow copy of d configured with a random in-memory HMAC key
// if d does not already have a PlaceholderKey. Short-lived hook processes use this when no
// readable deidentify-key is available so separate invocations never collide on [PERSON_1].
// Because the key is throwaway, ephemeralKey is marked true so DeidentifyEvent does not write
// unreproducible hmac: content hashes that would break HookCoverage deduplication.
func (d *Deidentifier) WithEphemeralKey() *Deidentifier {
	if d == nil || len(d.hmacKey) > 0 {
		return d
	}
	buf := make([]byte, deidentifyKeyBytes)
	if _, err := rand.Read(buf); err != nil {
		return d
	}
	return &Deidentifier{
		customTerms:    d.customTerms,
		customPatterns: d.customPatterns,
		hmacKey:        buf,
		ephemeralKey:   true,
		maxSessions:    d.maxSessions,
		maxEntities:    d.maxEntities,
		sessions:       make(map[string]*deidentifySessionState),
		lru:            list.New(),
	}
}

// HasPlaceholderKey reports whether d derives placeholders using a persistent local HMAC key
// (returning false for unkeyed or per-process ephemeral de-identifiers).
func (d *Deidentifier) HasPlaceholderKey() bool {
	return d != nil && len(d.hmacKey) > 0 && !d.ephemeralKey
}

// KeyedHash derives a stable, non-oracle keyed digest from rawHash using d's persistent local
// PlaceholderKey. When d is nil, unkeyed, ephemeral, or rawHash is empty or already keyed, it
// returns rawHash unchanged.
func (d *Deidentifier) KeyedHash(rawHash string) string {
	if !d.HasPlaceholderKey() || rawHash == "" || strings.HasPrefix(rawHash, "hmac:") {
		return rawHash
	}
	mac := hmac.New(sha256.New, d.hmacKey)
	mac.Write([]byte("content-hash\x00"))
	mac.Write([]byte(rawHash))
	return "hmac:" + hex.EncodeToString(mac.Sum(nil))
}

func buildTermPattern(term string) string {
	quoted := regexp.QuoteMeta(term)
	runes := []rune(term)
	prefix, suffix := "", ""
	if len(runes) > 0 && isWordRune(runes[0]) {
		prefix = `\b`
	}
	if len(runes) > 0 && isWordRune(runes[len(runes)-1]) {
		suffix = `\b`
	}
	return `(?i)` + prefix + quoted + suffix
}

func isWordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_'
}

type tripleStamp struct {
	primary planStamp
	sidecar planStamp
	keyFile planStamp
}

func statStamp(path string) planStamp {
	if path == "" {
		return planStamp{}
	}
	info, err := os.Stat(path)
	if err != nil {
		return planStamp{path: path}
	}
	return planStamp{
		ok:      true,
		path:    path,
		modTime: info.ModTime(),
		size:    info.Size(),
		mode:    info.Mode(),
	}
}

type cachedDeidentifier struct {
	mu      sync.Mutex
	stamp   tripleStamp
	current *Deidentifier
}

var cachedDeidentifiers sync.Map // configPath string -> *cachedDeidentifier

// DeidentifierForConfig returns a process-cached Deidentifier loaded from configPath (or its
// readable deidentify.json sidecar), reloading automatically when either file changes. Warnings
// about malformed custom rules are written once per file revision to os.Stderr.
func DeidentifierForConfig(configPath string) *Deidentifier {
	return DeidentifierForConfigWithWarn(configPath, func(err error) {
		fmt.Fprintf(os.Stderr, "beacon: warning: deidentify config %s: %v; falling back to built-in and valid rules\n", configPath, err)
	})
}

// DeidentifierForConfigWithWarn is DeidentifierForConfig with a caller-supplied warning sink
// (for example, a collector's zap.Logger). When de-identification is enabled in configPath or its
// sidecar but a custom rule is invalid, it warns once per file revision and fails closed with
// built-in plus valid custom rules rather than writing raw PII un-deidentified.
func DeidentifierForConfigWithWarn(configPath string, warn func(error)) *Deidentifier {
	configPath = strings.TrimSpace(configPath)
	if configPath == "" {
		return nil
	}
	entryAny, _ := cachedDeidentifiers.LoadOrStore(configPath, &cachedDeidentifier{})
	entry := entryAny.(*cachedDeidentifier)

	entry.mu.Lock()
	defer entry.mu.Unlock()

	sidecar := DeidentifySidecarPath(configPath)
	keyPath := DeidentifyKeyPath(configPath)
	nextStamp := tripleStamp{
		primary: statStamp(configPath),
		sidecar: statStamp(sidecar),
		keyFile: statStamp(keyPath),
	}
	if !nextStamp.primary.ok && !nextStamp.sidecar.ok {
		entry.stamp = tripleStamp{}
		entry.current = nil
		return nil
	}
	if entry.stamp == nextStamp {
		return entry.current
	}
	entry.stamp = nextStamp

	cfg, enabled, err := LoadDeidentifyConfigForReader(configPath)
	if err != nil {
		if enabled {
			fallback := buildFallbackDeidentifier(cfg)
			if warn != nil {
				warn(err)
			}
			entry.current = fallback
			return fallback
		}
		entry.current = nil
		return nil
	}
	if !enabled {
		entry.current = nil
		return nil
	}
	d, err := NewDeidentifier(cfg)
	if err != nil {
		fallback := buildFallbackDeidentifier(cfg)
		if warn != nil {
			warn(err)
		}
		entry.current = fallback
		return fallback
	}
	entry.current = d
	return d
}

// buildFallbackDeidentifier constructs a fail-closed Deidentifier using built-in detectors plus
// all valid custom terms and patterns from raw.
func buildFallbackDeidentifier(raw DeidentifyConfig) *Deidentifier {
	clean := DeidentifyConfig{Enabled: true}
	if _, err := parseDeidentifyKey(raw.PlaceholderKey); err == nil {
		clean.PlaceholderKey = raw.PlaceholderKey
	}
	for _, t := range raw.CustomTerms {
		if len(clean.CustomTerms) >= defaultMaxDeidentifyCustomRules {
			break
		}
		if _, err := NormalizeDeidentifyLabel(t.Label); err == nil && strings.TrimSpace(t.Term) != "" {
			clean.CustomTerms = append(clean.CustomTerms, t)
		}
	}
	for _, p := range raw.CustomPatterns {
		if len(clean.CustomPatterns) >= defaultMaxDeidentifyCustomRules {
			break
		}
		if _, err := NormalizeDeidentifyLabel(p.Label); err != nil || strings.TrimSpace(p.Pattern) == "" || len(p.Pattern) > defaultMaxDeidentifyPatternBytes {
			continue
		}
		if _, err := regexp.Compile(p.Pattern); err == nil {
			clean.CustomPatterns = append(clean.CustomPatterns, p)
		}
	}
	d, err := NewDeidentifier(clean)
	if err != nil || d == nil {
		d, _ = NewDeidentifier(DeidentifyConfig{Enabled: true})
	}
	return d
}

// ResetDeidentifierCache clears cached file-backed Deidentifiers. Intended for tests.
func ResetDeidentifierCache() {
	cachedDeidentifiers.Range(func(key, _ any) bool {
		cachedDeidentifiers.Delete(key)
		return true
	})
}

type deidentifySpan struct {
	start     int
	end       int
	label     string
	canonical string
	literal   string
	priority  int
	recall    bool
}

const (
	priorityCustom  = 100
	priorityCard    = 90
	priorityID      = 85
	priorityEmail   = 80
	priorityPhone   = 70
	priorityAmount  = 65
	priorityAddress = 60
	priorityOrg     = 50
	priorityPerson  = 45
	priorityRecall  = 40
)

var (
	// Existing placeholders ([PERSON_1], [PERSON_a1b2c3d4], [PERSON]) and [REDACTED] are protected.
	protectedTokenRe = regexp.MustCompile(`\[REDACTED\]|\[[A-Z][A-Z0-9_]{0,31}(?:_(?:\d+|[0-9a-f]{8}))?\]`)

	// CARD: 13-19 digits, optionally grouped with spaces or hyphens.
	cardCandidateRe = regexp.MustCompile(`(?:\d[ -]?){12,18}\d`)

	// ID: US SSN, IBAN, and explicitly labeled national/business identifiers.
	ssnCandidateRe  = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	ibanCandidateRe = regexp.MustCompile(`\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]){11,30}\b`)
	labeledIDRe     = regexp.MustCompile(`\b(?i:SSN|EIN|TIN|ITIN|Tax\s+ID|Passport(?:\s*(?:No\.?|Number|#))?|Employee\s+ID|Driver'?s?\s+License(?:\s*(?:No\.?|Number|#))?|National\s+ID|Customer\s+ID|Account\s*(?:No\.?|Number|#))\s*(?:[:=#]|(?i:is)\s+)\s*([A-Za-z0-9][A-Za-z0-9-]{3,24})`)

	// EMAIL: standard email address.
	emailCandidateRe = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}`)

	// PHONE: international or formatted local phone numbers (not bare timestamps/versions/IPs).
	intlPhoneRe    = regexp.MustCompile(`\+\d{1,3}[\s.\-](?:\(?\d{1,4}\)?[\s.\-]?){2,4}\d{2,4}`)
	usPhoneParenRe = regexp.MustCompile(`(?:\+?1[\s.\-])?\(\d{3}\)[\s.\-]?\d{3}[\s.\-]\d{4}`)
	usPhoneSepRe   = regexp.MustCompile(`(?:\+?1[\s.\-])?\d{3}[\s.\-]\d{3}[\s.\-]\d{4}`)
	labeledPhoneRe = regexp.MustCompile(`\b(?i:Phone|Tel|Telephone|Mobile|Cell|Fax)\s*(?:[:=#]|(?i:at)\s+)\s*(\+?\d[\d\s().\-]{7,18}\d)`)

	// AMOUNT: currency symbol + number or ISO currency code + number.
	symbolAmountRe = regexp.MustCompile(`(?:(?:US|CA|AU|NZ|HK|SG|S)\$|[\$€£¥₹])\s*(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d{1,2})?(?:\s*(?:[KMBTkmbt]|thousand|million|billion|trillion)\b)?`)
	isoPrefixAmtRe = regexp.MustCompile(`\b(?:USD|EUR|GBP|JPY|CAD|AUD|CHF|CNY|RMB|INR)\s*(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d{1,2})?(?:\s*(?:[KMBTkmbt]|thousand|million|billion|trillion)\b)?`)
	isoSuffixAmtRe = regexp.MustCompile(`\b(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d{1,2})?(?:\s*(?:[KMBTkmbt]|thousand|million|billion|trillion))?\s*(?:USD|EUR|GBP|JPY|CAD|AUD|CHF|CNY|RMB|INR)\b`)

	// ADDRESS: street number + street name + street suffix (+ optional unit/city/state/zip) or labeled address.
	streetAddressRe  = regexp.MustCompile(`\b\d{1,6}\s+(?:[NSEW]\.?\s+)?[A-Z][A-Za-z0-9'.\-]+(?:\s+[A-Z][A-Za-z0-9'.\-]+){0,3}\s+(?:Street|St\.?|Avenue|Ave\.?|Boulevard|Blvd\.?|Road|Rd\.?|Drive|Dr\.?|Lane|Ln\.?|Court|Ct\.?|Way|Parkway|Pkwy\.?|Place|Pl\.?|Circle|Cir\.?|Terrace|Ter\.?|Trail|Trl\.?|Highway|Hwy\.?)(?:,?\s*(?:Suite|Ste\.?|Apt\.?|Unit|#)\s*[A-Za-z0-9\-]+)?(?:,\s*[A-Z][A-Za-z .'\-]{1,30}(?:,\s*[A-Z]{2}(?:\s+\d{5}(?:-\d{4})?)?)?)?`)
	labeledAddressRe = regexp.MustCompile(`\b(?i:Street|Billing|Shipping|Home|Mailing|Office|Physical)\s+(?i:Address)\s*:\s*([^\n;]{8,120})`)

	// ORG: capitalized name + legal entity suffix.
	orgCandidateRe = regexp.MustCompile(`\b[A-Z][A-Za-z0-9&'.\-]*(?:\s+(?:[A-Z][A-Za-z0-9&'.\-]*|&|of|and|the|for)){0,5}\s+(?:Inc\.|Inc\b|LLC\b|L\.L\.C\.|Ltd\.|Ltd\b|Limited\b|Corp\.|Corp\b|Corporation\b|Co\.|GmbH\b|AG\b|S\.A\.|S\.A\.R\.L\.|B\.V\.|N\.V\.|PLC\b|P\.L\.C\.|LLP\b|L\.L\.P\.|Pty\.?\s+Ltd\.?|Pvt\.?\s+Ltd\.?|Holdings\b|Enterprises\b|Partners\b|Ventures\b|Group\b)`)

	// PERSON: case-insensitive trigger words only; the captured name MUST be capitalized so
	// ordinary lowercase phrases like "Thanks for the fix" never match.
	labeledPersonRe   = regexp.MustCompile(`\b(?i:Contact|Customer|Client|Employee|Manager|Owner|Author|Recipient|Sender|Patient|Applicant|Candidate|Assignee|Reviewer|Approver|Supervisor|Director|CEO|CFO|CTO|VP|Founder|Representative|Prepared\s+by|Signed\s+by|Submitted\s+by|Approved\s+by|Requested\s+by|Attn|Full\s+Name)\s*:\s*([A-Z][a-z]{1,20}\s+(?:[A-Z]\.?\s+)?[A-Z][a-zA-Z'\-]{1,24})`)
	honorificPersonRe = regexp.MustCompile(`\b(?:Mr\.|Mrs\.|Ms\.|Miss|Dr\.|Prof\.)\s+([A-Z][a-z]{1,20}(?:\s+(?:[A-Z]\.?\s+)?[A-Z][a-zA-Z'\-]{1,24})?)`)
	greetingPersonRe  = regexp.MustCompile(`\b(?i:Dear|Hi|Hello|Hey|Thanks|Regards|Sincerely|Best\s+regards|Warm\s+regards),?\s+([A-Z][a-z]{1,20}\s+(?:[A-Z]\.?\s+)?[A-Z][a-zA-Z'\-]{1,24})`)
)

// DeidentifyString replaces detected entities in text with placeholders that remain stable
// across calls sharing the same sessionKey. It returns the resulting text and whether any
// entity was replaced.
func (d *Deidentifier) DeidentifyString(sessionKey, text string) (string, bool) {
	if d == nil || text == "" {
		return text, false
	}
	if sessionKey == "" {
		sessionKey = "_default"
	}

	protected := findProtectedSpans(text)
	var spans []deidentifySpan

	// 1. Custom patterns & terms.
	for _, pat := range d.customPatterns {
		for _, loc := range pat.re.FindAllStringIndex(text, -1) {
			if loc[0] == loc[1] {
				continue
			}
			val := text[loc[0]:loc[1]]
			spans = append(spans, deidentifySpan{
				start: loc[0], end: loc[1],
				label: pat.label, canonical: canonicalizeEntity(pat.label, val),
				literal: val, priority: priorityCustom,
			})
		}
	}
	for _, term := range d.customTerms {
		for _, loc := range term.re.FindAllStringIndex(text, -1) {
			if loc[0] == loc[1] {
				continue
			}
			val := text[loc[0]:loc[1]]
			spans = append(spans, deidentifySpan{
				start: loc[0], end: loc[1],
				label: term.label, canonical: canonicalizeEntity(term.label, val),
				literal: val, priority: priorityCustom,
			})
		}
	}

	// 2. Built-in entity detectors.
	spans = appendCardSpans(spans, text)
	spans = appendIDSpans(spans, text)
	spans = appendEmailSpans(spans, text)
	spans = appendPhoneSpans(spans, text)
	spans = appendAmountSpans(spans, text)
	spans = appendAddressSpans(spans, text)
	spans = appendOrgSpans(spans, text)
	spans = appendPersonSpans(spans, text)

	// 3. Session recall: catch bare repeat mentions of PERSON/ORG already identified in this session.
	recallList := d.sessionRecallSnapshot(sessionKey)
	if len(recallList) > 0 {
		spans = appendRecallSpans(spans, text, recallList)
	}

	if len(spans) == 0 {
		return text, false
	}

	// Resolve overlapping spans: longest match wins so a shorter custom term never splits
	// an enclosing email, address, card, or full organization name; priority breaks ties.
	sort.Slice(spans, func(i, j int) bool {
		li, lj := spans[i].end-spans[i].start, spans[j].end-spans[j].start
		if li != lj {
			return li > lj
		}
		if spans[i].priority != spans[j].priority {
			return spans[i].priority > spans[j].priority
		}
		return spans[i].start < spans[j].start
	})

	accepted := make([]deidentifySpan, 0, len(spans))
	for _, s := range spans {
		if overlapsAnyProtected(s.start, s.end, protected) {
			continue
		}
		if overlapsAnySpan(s.start, s.end, accepted) {
			continue
		}
		accepted = append(accepted, s)
	}
	if len(accepted) == 0 {
		return text, false
	}

	sort.Slice(accepted, func(i, j int) bool { return accepted[i].start < accepted[j].start })

	var b strings.Builder
	b.Grow(len(text))
	cursor := 0
	for _, s := range accepted {
		b.WriteString(text[cursor:s.start])
		placeholder := d.placeholderFor(sessionKey, s.label, s.canonical, s.literal, s.recall)
		b.WriteString(placeholder)
		cursor = s.end
	}
	b.WriteString(text[cursor:])
	return b.String(), true
}

func (d *Deidentifier) sessionRecallSnapshot(sessionKey string) []deidentifyRecallEntry {
	d.mu.Lock()
	defer d.mu.Unlock()
	sess, ok := d.sessions[sessionKey]
	if !ok || len(sess.recall) == 0 {
		return nil
	}
	out := make([]deidentifyRecallEntry, len(sess.recall))
	copy(out, sess.recall)
	return out
}

func (d *Deidentifier) placeholderFor(sessionKey, label, canonical, literal string, recordRecall bool) string {
	d.mu.Lock()
	defer d.mu.Unlock()

	sess := d.getOrCreateSessionLocked(sessionKey)
	mapKey := label + "\x00" + canonical
	if existing, ok := sess.mapping[mapKey]; ok {
		return existing
	}

	var placeholder string
	if len(d.hmacKey) > 0 {
		// Deterministic cross-process placeholder scoped to sessionKey + label + canonical.
		mac := hmac.New(sha256.New, d.hmacKey)
		mac.Write([]byte(sessionKey))
		mac.Write([]byte{0})
		mac.Write([]byte(label))
		mac.Write([]byte{0})
		mac.Write([]byte(canonical))
		tag := hex.EncodeToString(mac.Sum(nil))[:8]
		placeholder = "[" + label + "_" + tag + "]"
		if len(sess.mapping) < d.maxEntities {
			sess.mapping[mapKey] = placeholder
		}
	} else {
		if len(sess.mapping) >= d.maxEntities {
			// Fail closed once a session hits its per-session entity cap: still replace
			// the entity with a generic placeholder rather than leaking raw PII.
			return "[" + label + "]"
		}
		next := sess.counts[label] + 1
		sess.counts[label] = next
		placeholder = "[" + label + "_" + strconv.Itoa(next) + "]"
		sess.mapping[mapKey] = placeholder
	}

	if recordRecall && len(literal) >= 4 && len(literal) <= defaultMaxDeidentifySessionRecallLen && !sess.recallSeen[mapKey] && len(sess.recall) < d.maxEntities {
		if re, err := regexp.Compile(buildTermPattern(literal)); err == nil {
			sess.recallSeen[mapKey] = true
			sess.recall = append(sess.recall, deidentifyRecallEntry{
				label:       label,
				canonical:   canonical,
				placeholder: placeholder,
				re:          re,
			})
		}
	}
	return placeholder
}

func (d *Deidentifier) getOrCreateSessionLocked(sessionKey string) *deidentifySessionState {
	if sess, ok := d.sessions[sessionKey]; ok {
		d.lru.MoveToFront(sess.elem)
		return sess
	}
	for len(d.sessions) >= d.maxSessions && d.lru.Len() > 0 {
		back := d.lru.Back()
		if back == nil {
			break
		}
		evicted := back.Value.(*deidentifySessionState)
		d.lru.Remove(back)
		delete(d.sessions, evicted.key)
	}
	sess := &deidentifySessionState{
		key:        sessionKey,
		mapping:    make(map[string]string),
		counts:     make(map[string]int),
		recallSeen: make(map[string]bool),
	}
	sess.elem = d.lru.PushFront(sess)
	d.sessions[sessionKey] = sess
	return sess
}

func findProtectedSpans(text string) [][2]int {
	if !strings.Contains(text, "[") {
		return nil
	}
	locs := protectedTokenRe.FindAllStringIndex(text, -1)
	if len(locs) == 0 {
		return nil
	}
	out := make([][2]int, len(locs))
	for i, loc := range locs {
		out[i] = [2]int{loc[0], loc[1]}
	}
	return out
}

func overlapsAnyProtected(start, end int, protected [][2]int) bool {
	for _, p := range protected {
		if start < p[1] && p[0] < end {
			return true
		}
	}
	return false
}

func overlapsAnySpan(start, end int, spans []deidentifySpan) bool {
	for _, s := range spans {
		if start < s.end && s.start < end {
			return true
		}
	}
	return false
}

func canonicalizeEntity(label, raw string) string {
	trimmed := strings.TrimSpace(raw)
	switch label {
	case DeidentifyLabelEmail:
		return strings.ToLower(trimmed)
	case DeidentifyLabelCard:
		return digitsOnly(trimmed)
	case DeidentifyLabelPhone:
		digits := digitsOnly(trimmed)
		if strings.HasPrefix(trimmed, "+") {
			return "+" + digits
		}
		return digits
	case DeidentifyLabelID:
		return alnumUpperOnly(trimmed)
	default:
		return strings.ToLower(collapseSpaces(trimmed))
	}
}

func digitsOnly(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func alnumUpperOnly(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9', c >= 'A' && c <= 'Z':
			b.WriteByte(c)
		case c >= 'a' && c <= 'z':
			b.WriteByte(c - 'a' + 'A')
		}
	}
	return b.String()
}

func collapseSpaces(s string) string {
	fields := strings.Fields(s)
	return strings.Join(fields, " ")
}

func isBoundaryByte(b byte) bool {
	return !((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_')
}

func hasTokenBoundaries(text string, start, end int) bool {
	if start > 0 && !isBoundaryByte(text[start-1]) {
		return false
	}
	if end < len(text) && !isBoundaryByte(text[end]) {
		return false
	}
	return true
}

func appendCardSpans(spans []deidentifySpan, text string) []deidentifySpan {
	for _, loc := range cardCandidateRe.FindAllStringIndex(text, -1) {
		start, end := loc[0], loc[1]
		if !hasNumericBoundaries(text, start, end) {
			continue
		}
		raw := text[start:end]
		digits := digitsOnly(raw)
		if len(digits) < 13 || len(digits) > 19 {
			continue
		}
		if allSameByte(digits) {
			continue
		}
		hasSep := strings.ContainsAny(raw, " -")
		if !hasSep && !isRecognizedCardIIN(digits) {
			continue
		}
		if !validLuhn(digits) {
			continue
		}
		spans = append(spans, deidentifySpan{
			start: start, end: end,
			label:     DeidentifyLabelCard,
			canonical: digits,
			literal:   raw,
			priority:  priorityCard,
		})
	}
	return spans
}

func hasNumericBoundaries(text string, start, end int) bool {
	if start > 0 {
		prev := text[start-1]
		if !isBoundaryByte(prev) || prev == '.' || prev == '-' || prev == '/' {
			return false
		}
	}
	if end < len(text) {
		next := text[end]
		if !isBoundaryByte(next) || next == '-' || next == '/' {
			return false
		}
		// Reject a trailing dot only when followed by another token character (e.g. IPv4/semver),
		// not when it is sentence punctuation like "415-555-0199.".
		if next == '.' && end+1 < len(text) && !isBoundaryByte(text[end+1]) {
			return false
		}
	}
	return true
}

func allSameByte(s string) bool {
	for i := 1; i < len(s); i++ {
		if s[i] != s[0] {
			return false
		}
	}
	return len(s) > 0
}

func isRecognizedCardIIN(digits string) bool {
	n := len(digits)
	if n < 13 || n > 19 {
		return false
	}
	if digits[0] == '4' && (n == 13 || n == 16 || n == 19) {
		return true
	}
	p2, _ := strconv.Atoi(digits[:2])
	p4, _ := strconv.Atoi(digits[:4])
	if n == 16 && ((p2 >= 51 && p2 <= 55) || (p4 >= 2221 && p4 <= 2720)) {
		return true
	}
	if n == 15 && (p2 == 34 || p2 == 37) {
		return true
	}
	p3, _ := strconv.Atoi(digits[:3])
	if n >= 16 && (p4 == 6011 || p2 == 65 || (p3 >= 644 && p3 <= 649)) {
		return true
	}
	if n >= 16 && p4 >= 3528 && p4 <= 3589 {
		return true
	}
	if n == 14 && ((p3 >= 300 && p3 <= 305) || p2 == 36 || p2 == 38) {
		return true
	}
	if n >= 16 && p2 == 62 {
		return true
	}
	return false
}

func validLuhn(digits string) bool {
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if d < 0 || d > 9 {
			return false
		}
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

func appendIDSpans(spans []deidentifySpan, text string) []deidentifySpan {
	for _, loc := range ssnCandidateRe.FindAllStringIndex(text, -1) {
		start, end := loc[0], loc[1]
		if !hasNumericBoundaries(text, start, end) {
			continue
		}
		raw := text[start:end]
		if !validSSN(raw) {
			continue
		}
		spans = append(spans, deidentifySpan{
			start: start, end: end,
			label:     DeidentifyLabelID,
			canonical: alnumUpperOnly(raw),
			literal:   raw,
			priority:  priorityID,
		})
	}
	for _, loc := range ibanCandidateRe.FindAllStringIndex(text, -1) {
		start, end := loc[0], loc[1]
		if !hasTokenBoundaries(text, start, end) {
			continue
		}
		raw := text[start:end]
		compact := alnumUpperOnly(raw)
		if !validIBAN(compact) {
			continue
		}
		spans = append(spans, deidentifySpan{
			start: start, end: end,
			label:     DeidentifyLabelID,
			canonical: compact,
			literal:   raw,
			priority:  priorityID,
		})
	}
	for _, sub := range labeledIDRe.FindAllStringSubmatchIndex(text, -1) {
		valStart, valEnd := sub[2], sub[3]
		if valStart < 0 || valEnd <= valStart {
			continue
		}
		val := text[valStart:valEnd]
		if !containsDigit(val) {
			continue
		}
		spans = append(spans, deidentifySpan{
			start: valStart, end: valEnd,
			label:     DeidentifyLabelID,
			canonical: alnumUpperOnly(val),
			literal:   val,
			priority:  priorityID,
		})
	}
	return spans
}

func validSSN(ssn string) bool {
	if len(ssn) != 11 || ssn[3] != '-' || ssn[6] != '-' {
		return false
	}
	area, err1 := strconv.Atoi(ssn[0:3])
	group, err2 := strconv.Atoi(ssn[4:6])
	serial, err3 := strconv.Atoi(ssn[7:11])
	if err1 != nil || err2 != nil || err3 != nil {
		return false
	}
	if area == 0 || area == 666 || area >= 900 || group == 0 || serial == 0 {
		return false
	}
	return true
}

var ibanCountryLengths = map[string]int{
	"AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22,
	"BH": 22, "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22,
	"DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24, "FI": 18, "FO": 18, "FR": 27,
	"GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28, "HR": 21, "HU": 28,
	"IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20,
	"LB": 28, "LC": 32, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MD": 24,
	"ME": 22, "MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18, "NO": 15, "PK": 24,
	"PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "SA": 24, "SE": 24,
	"SI": 19, "SK": 24, "SM": 27, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24,
	"XK": 20,
}

func validIBAN(compact string) bool {
	if len(compact) < 15 || len(compact) > 34 {
		return false
	}
	expectedLen, known := ibanCountryLengths[compact[:2]]
	if !known || len(compact) != expectedLen {
		return false
	}
	rearranged := compact[4:] + compact[:4]
	rem := 0
	for i := 0; i < len(rearranged); i++ {
		c := rearranged[i]
		switch {
		case c >= '0' && c <= '9':
			rem = (rem*10 + int(c-'0')) % 97
		case c >= 'A' && c <= 'Z':
			val := int(c-'A') + 10
			rem = (rem*100 + val) % 97
		default:
			return false
		}
	}
	return rem == 1
}

func containsDigit(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			return true
		}
	}
	return false
}

var nonEmailExtensions = map[string]bool{
	"png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true, "webp": true, "ico": true,
	"css": true, "js": true, "ts": true, "tsx": true, "jsx": true, "go": true, "py": true,
	"rs": true, "rb": true, "java": true, "json": true, "yaml": true, "yml": true, "toml": true,
	"xml": true, "html": true, "md": true, "txt": true, "sh": true, "lock": true, "map": true,
}

var gitSSHHosts = map[string]bool{
	"github.com":        true,
	"gitlab.com":        true,
	"bitbucket.org":     true,
	"ssh.dev.azure.com": true,
}

func appendEmailSpans(spans []deidentifySpan, text string) []deidentifySpan {
	if !strings.Contains(text, "@") {
		return spans
	}
	for _, loc := range emailCandidateRe.FindAllStringIndex(text, -1) {
		start, end := loc[0], loc[1]
		if start > 0 {
			prev := text[start-1]
			if !isBoundaryByte(prev) || prev == '@' || prev == '/' || prev == '.' {
				continue
			}
		}
		if end < len(text) && !isBoundaryByte(text[end]) {
			continue
		}
		if start >= 3 && text[start-3:start] == "://" {
			continue
		}
		raw := text[start:end]
		local, domain, ok := strings.Cut(raw, "@")
		if !ok || local == "" || domain == "" {
			continue
		}
		if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
			continue
		}
		if strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") {
			continue
		}
		domainLower := strings.ToLower(domain)
		if strings.EqualFold(local, "git") && (gitSSHHosts[domainLower] || (end < len(text) && text[end] == ':')) {
			continue
		}
		dot := strings.LastIndexByte(domainLower, '.')
		if dot >= 0 {
			tld := domainLower[dot+1:]
			firstLabel := domainLower[:dot]
			if nonEmailExtensions[tld] && (len(firstLabel) > 0 && firstLabel[0] >= '0' && firstLabel[0] <= '9') {
				continue
			}
		}
		spans = append(spans, deidentifySpan{
			start: start, end: end,
			label:     DeidentifyLabelEmail,
			canonical: strings.ToLower(raw),
			literal:   raw,
			priority:  priorityEmail,
		})
	}
	return spans
}

func appendPhoneSpans(spans []deidentifySpan, text string) []deidentifySpan {
	addPhone := func(start, end int, allowShort bool) {
		raw := strings.TrimSpace(text[start:end])
		digits := digitsOnly(raw)
		minDigits := 10
		if allowShort {
			minDigits = 7
		}
		if len(digits) < minDigits || len(digits) > 15 {
			return
		}
		if allSameByte(digits) {
			return
		}
		spans = append(spans, deidentifySpan{
			start: start, end: end,
			label:     DeidentifyLabelPhone,
			canonical: canonicalizeEntity(DeidentifyLabelPhone, raw),
			literal:   raw,
			priority:  priorityPhone,
		})
	}

	for _, loc := range intlPhoneRe.FindAllStringIndex(text, -1) {
		if loc[0] > 0 && !isBoundaryByte(text[loc[0]-1]) {
			continue
		}
		if loc[1] < len(text) && (!isBoundaryByte(text[loc[1]]) || text[loc[1]] == '-' || (text[loc[1]] == '.' && loc[1]+1 < len(text) && !isBoundaryByte(text[loc[1]+1]))) {
			continue
		}
		addPhone(loc[0], loc[1], false)
	}
	for _, loc := range usPhoneParenRe.FindAllStringIndex(text, -1) {
		if loc[0] > 0 && !isBoundaryByte(text[loc[0]-1]) {
			continue
		}
		if loc[1] < len(text) && (!isBoundaryByte(text[loc[1]]) || text[loc[1]] == '-' || (text[loc[1]] == '.' && loc[1]+1 < len(text) && !isBoundaryByte(text[loc[1]+1]))) {
			continue
		}
		addPhone(loc[0], loc[1], false)
	}
	for _, loc := range usPhoneSepRe.FindAllStringIndex(text, -1) {
		if !hasNumericBoundaries(text, loc[0], loc[1]) {
			continue
		}
		if loc[0] > 0 && (text[loc[0]-1] == 'v' || text[loc[0]-1] == 'V') {
			continue
		}
		addPhone(loc[0], loc[1], false)
	}
	for _, sub := range labeledPhoneRe.FindAllStringSubmatchIndex(text, -1) {
		valStart, valEnd := sub[2], sub[3]
		if valStart < 0 || valEnd <= valStart {
			continue
		}
		addPhone(valStart, valEnd, true)
	}
	return spans
}

func appendAmountSpans(spans []deidentifySpan, text string) []deidentifySpan {
	if strings.ContainsAny(text, "$€£¥₹") {
		for _, loc := range symbolAmountRe.FindAllStringIndex(text, -1) {
			start, end := loc[0], loc[1]
			if start > 0 && !isBoundaryByte(text[start-1]) {
				continue
			}
			if end < len(text) && !isBoundaryByte(text[end]) {
				continue
			}
			raw := text[start:end]
			if strings.HasPrefix(raw, "$") && len(raw) == 2 && raw[1] >= '0' && raw[1] <= '9' {
				continue
			}
			spans = append(spans, deidentifySpan{
				start: start, end: end,
				label:     DeidentifyLabelAmount,
				canonical: canonicalizeEntity(DeidentifyLabelAmount, raw),
				literal:   raw,
				priority:  priorityAmount,
			})
		}
	}
	for _, re := range []*regexp.Regexp{isoPrefixAmtRe, isoSuffixAmtRe} {
		for _, loc := range re.FindAllStringIndex(text, -1) {
			start, end := loc[0], loc[1]
			if !hasTokenBoundaries(text, start, end) {
				continue
			}
			raw := text[start:end]
			spans = append(spans, deidentifySpan{
				start: start, end: end,
				label:     DeidentifyLabelAmount,
				canonical: canonicalizeEntity(DeidentifyLabelAmount, raw),
				literal:   raw,
				priority:  priorityAmount,
			})
		}
	}
	return spans
}

func appendAddressSpans(spans []deidentifySpan, text string) []deidentifySpan {
	for _, loc := range streetAddressRe.FindAllStringIndex(text, -1) {
		start, end := loc[0], loc[1]
		if start > 0 && !isBoundaryByte(text[start-1]) {
			continue
		}
		if end < len(text) && !isBoundaryByte(text[end]) {
			continue
		}
		raw := strings.TrimRight(text[start:end], " ,")
		actualEnd := start + len(raw)
		if actualEnd <= start {
			continue
		}
		spans = append(spans, deidentifySpan{
			start: start, end: actualEnd,
			label:     DeidentifyLabelAddress,
			canonical: canonicalizeEntity(DeidentifyLabelAddress, raw),
			literal:   raw,
			priority:  priorityAddress,
		})
	}
	for _, sub := range labeledAddressRe.FindAllStringSubmatchIndex(text, -1) {
		valStart, valEnd := sub[2], sub[3]
		if valStart < 0 || valEnd <= valStart {
			continue
		}
		raw := strings.TrimSpace(text[valStart:valEnd])
		if raw == "" || looksLikeTechnicalAddress(raw) {
			continue
		}
		trimmedStart := valStart + strings.Index(text[valStart:valEnd], raw)
		trimmedEnd := trimmedStart + len(raw)
		spans = append(spans, deidentifySpan{
			start: trimmedStart, end: trimmedEnd,
			label:     DeidentifyLabelAddress,
			canonical: canonicalizeEntity(DeidentifyLabelAddress, raw),
			literal:   raw,
			priority:  priorityAddress,
		})
	}
	return spans
}

func looksLikeTechnicalAddress(s string) bool {
	lower := strings.ToLower(s)
	return strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "0x") ||
		strings.HasPrefix(lower, "/") ||
		strings.HasPrefix(lower, "~/") ||
		strings.HasPrefix(lower, "127.0.0.1") ||
		strings.HasPrefix(lower, "localhost")
}

var orgLeadingStopwords = map[string]bool{
	"the": true, "a": true, "an": true, "at": true, "from": true, "to": true,
	"for": true, "with": true, "by": true, "in": true, "on": true, "of": true,
	"between": true, "regarding": true, "about": true, "contact": true, "email": true,
	"send": true, "invoice": true, "pay": true, "paid": true, "call": true,
	"this": true, "that": true, "our": true, "your": true, "their": true, "my": true,
	"dear": true, "hi": true, "hello": true, "signed": true, "via": true, "per": true,
}

var orgSuffixWords = map[string]bool{
	"inc": true, "inc.": true, "llc": true, "l.l.c.": true, "ltd": true, "ltd.": true,
	"limited": true, "corp": true, "corp.": true, "corporation": true, "co.": true,
	"gmbh": true, "ag": true, "s.a.": true, "s.a.r.l.": true, "b.v.": true, "n.v.": true,
	"plc": true, "p.l.c.": true, "llp": true, "l.l.p.": true, "pty": true, "pty.": true,
	"pvt": true, "pvt.": true, "holdings": true, "enterprises": true, "partners": true,
	"ventures": true, "group": true,
}

func appendOrgSpans(spans []deidentifySpan, text string) []deidentifySpan {
	for _, loc := range orgCandidateRe.FindAllStringIndex(text, -1) {
		start, end := loc[0], loc[1]
		if end < len(text) && !isBoundaryByte(text[end]) {
			continue
		}
		raw := text[start:end]
		trimmedStart, trimmed := trimLeadingOrgStopwords(start, raw)
		if trimmed == "" {
			continue
		}
		fields := strings.Fields(trimmed)
		substantive := 0
		for _, f := range fields {
			fl := strings.ToLower(f)
			if !orgSuffixWords[fl] && !orgLeadingStopwords[fl] && fl != "&" && fl != "and" {
				substantive++
			}
		}
		if substantive == 0 {
			continue
		}
		spans = append(spans, deidentifySpan{
			start: trimmedStart, end: trimmedStart + len(trimmed),
			label:     DeidentifyLabelOrg,
			canonical: canonicalizeEntity(DeidentifyLabelOrg, trimmed),
			literal:   trimmed,
			priority:  priorityOrg,
			recall:    true,
		})
	}
	return spans
}

func trimLeadingOrgStopwords(baseStart int, raw string) (int, string) {
	offset := 0
	s := raw
	for {
		idx := strings.IndexAny(s, " \t")
		if idx < 0 {
			break
		}
		first := s[:idx]
		if !orgLeadingStopwords[strings.ToLower(first)] {
			break
		}
		rest := strings.TrimLeft(s[idx:], " \t")
		offset += len(s) - len(rest)
		s = rest
	}
	return baseStart + offset, s
}

var nonPersonWords = map[string]bool{
	"claude": true, "code": true, "github": true, "gitlab": true, "beacon": true,
	"openai": true, "anthropic": true, "google": true, "cursor": true, "codex": true,
	"system": true, "error": true, "server": true, "client": true, "test": true,
	"build": true, "pull": true, "request": true, "merge": true, "branch": true,
	"commit": true, "file": true, "path": true, "session": true, "token": true,
	"secret": true, "config": true, "admin": true, "support": true, "team": true,
	"sales": true, "billing": true, "help": true, "all": true, "everyone": true,
	"folks": true, "there": true, "again": true, "local": true, "host": true,
	"open": true, "source": true, "visual": true, "studio": true, "node": true,
	"modules": true, "stack": true, "trace": true, "exit": true, "suite": true,
	"tool": true, "prompt": true, "agent": true, "model": true, "endpoint": true,
}

func isPlausiblePersonName(name string) bool {
	fields := strings.Fields(name)
	if len(fields) == 0 || len(fields) > 3 {
		return false
	}
	for _, f := range fields {
		clean := strings.TrimSuffix(strings.ToLower(f), ".")
		if nonPersonWords[clean] {
			return false
		}
	}
	return true
}

func appendPersonSpans(spans []deidentifySpan, text string) []deidentifySpan {
	for _, re := range []*regexp.Regexp{labeledPersonRe, honorificPersonRe, greetingPersonRe} {
		for _, sub := range re.FindAllStringSubmatchIndex(text, -1) {
			valStart, valEnd := sub[2], sub[3]
			if valStart < 0 || valEnd <= valStart {
				continue
			}
			if valEnd < len(text) && !isBoundaryByte(text[valEnd]) {
				continue
			}
			name := strings.TrimSpace(text[valStart:valEnd])
			if !isPlausiblePersonName(name) {
				continue
			}
			spans = append(spans, deidentifySpan{
				start: valStart, end: valEnd,
				label:     DeidentifyLabelPerson,
				canonical: canonicalizeEntity(DeidentifyLabelPerson, name),
				literal:   name,
				priority:  priorityPerson,
				recall:    true,
			})
		}
	}
	return spans
}

func appendRecallSpans(spans []deidentifySpan, text string, entries []deidentifyRecallEntry) []deidentifySpan {
	for _, entry := range entries {
		if entry.re == nil {
			continue
		}
		for _, loc := range entry.re.FindAllStringIndex(text, -1) {
			start, end := loc[0], loc[1]
			if start >= end {
				continue
			}
			spans = append(spans, deidentifySpan{
				start: start, end: end,
				label:     entry.label,
				canonical: entry.canonical,
				literal:   text[start:end],
				priority:  priorityRecall,
			})
		}
	}
	return spans
}

// DeidentifySessionKey returns the in-memory session key used to scope placeholders for
// a harness and session ID.
func DeidentifySessionKey(harness, sessionID string) string {
	h := NormalizeHarnessName(harness)
	id := strings.TrimSpace(sessionID)
	if id != "" {
		return h + "\x00" + id
	}
	if h != "" {
		return h + "\x00_default"
	}
	return "_default"
}

// sessionKeyForEvent derives the in-memory session key used to scope placeholders for event.
func sessionKeyForEvent(event Event) string {
	if event.Session != nil && strings.TrimSpace(event.Session.ID) != "" {
		return DeidentifySessionKey(event.Harness.Name, event.Session.ID)
	}
	if event.GenAI != nil && event.GenAI.Conversation != nil && strings.TrimSpace(event.GenAI.Conversation.ID) != "" {
		return DeidentifySessionKey(event.Harness.Name, event.GenAI.Conversation.ID)
	}
	if event.Trace != nil && strings.TrimSpace(event.Trace.ID) != "" {
		return DeidentifySessionKey(event.Harness.Name, "trace:"+strings.TrimSpace(event.Trace.ID))
	}
	return DeidentifySessionKey(event.Harness.Name, "")
}

// DeidentifyEvent applies de-identification to retained content fields on event in place
// and stamps content.retention = ContentRetentionDeidentified. Events already stripped to
// metadata-only retention are left untouched. Returns whether any string in event changed.
func (d *Deidentifier) DeidentifyEvent(event *Event) bool {
	if d == nil || event == nil {
		return false
	}
	if event.Content != nil && event.Content.Retention == ContentRetentionMetadata {
		return false
	}

	sessionKey := sessionKeyForEvent(*event)
	changed := false
	apply := func(s *string) {
		if s == nil || *s == "" {
			return
		}
		next, ok := d.DeidentifyString(sessionKey, *s)
		if ok {
			*s = next
			changed = true
		}
	}

	apply(&event.Message)
	if event.Prompt != nil {
		apply(&event.Prompt.Text)
	}
	if event.Tool != nil {
		apply(&event.Tool.Command)
	}
	if event.Command != nil {
		apply(&event.Command.Command)
		apply(&event.Command.Output)
	}
	if event.File != nil {
		diffChanged := false
		if event.File.Diff != "" {
			if next, ok := d.DeidentifyString(sessionKey, event.File.Diff); ok {
				event.File.Diff = next
				changed = true
				diffChanged = true
			}
		}
		if diffChanged && event.File.DiffHash != "" {
			if d.HasPlaceholderKey() {
				event.File.DiffHash = d.KeyedHash(event.File.DiffHash)
			} else {
				event.File.DiffHash = ""
			}
		}
	}
	if event.Approval != nil {
		apply(&event.Approval.Reason)
	}
	if event.Policy != nil {
		apply(&event.Policy.Reason)
	}
	if event.Meeting != nil {
		m := *event.Meeting
		apply(&m.Title)
		if len(m.Participants) > 0 {
			participants := make([]string, len(m.Participants))
			for i, p := range m.Participants {
				next, ok := d.DeidentifyString(sessionKey, p)
				if ok {
					participants[i] = next
					changed = true
					continue
				}
				trimmed := strings.TrimSpace(p)
				if trimmed != "" && !protectedTokenRe.MatchString(trimmed) {
					participants[i] = d.placeholderFor(sessionKey, DeidentifyLabelPerson, canonicalizeEntity(DeidentifyLabelPerson, trimmed), trimmed, true)
					changed = true
				} else {
					participants[i] = p
				}
			}
			m.Participants = participants
		}
		event.Meeting = &m
	}
	if event.GenAI != nil {
		var genChanged bool
		event.GenAI, genChanged = d.deidentifyGenAI(sessionKey, event.GenAI)
		if genChanged {
			changed = true
		}
	}
	if event.Raw != nil {
		var rawChanged bool
		event.Raw, rawChanged = d.deidentifyRawMap(sessionKey, event.Raw, 0)
		if rawChanged {
			changed = true
		}
	}
	if event.Content != nil && len(event.Content.Excerpts) > 0 {
		excerpts := make([]ContentExcerpt, len(event.Content.Excerpts))
		copy(excerpts, event.Content.Excerpts)
		for i := range excerpts {
			if next, ok := d.DeidentifyString(sessionKey, excerpts[i].Text); ok {
				excerpts[i].Text = next
				changed = true
			}
		}
		c := *event.Content
		c.Excerpts = excerpts
		event.Content = &c
	}

	// Mark the event as de-identified so findings and shared traces reflect the retention level.
	if event.Content != nil {
		c := *event.Content
		c.Retention = ContentRetentionDeidentified
		c.Redacted = true
		if changed {
			if c.Hash != "" {
				if d.HasPlaceholderKey() {
					// Keyed digest preserves prompt dedupe (HookCoverage / LiveCoverage)
					// without exposing a plain-hash oracle for raw PII.
					c.Hash = d.KeyedHash(c.Hash)
				} else {
					// Unkeyed or ephemeral de-identification must never leave a plain
					// SHA-256 of raw PII (nor an unreproducible throwaway hmac:) behind.
					c.Hash = ""
				}
			}
			c.redaction = nil
		}
		event.Content = &c
	} else if changed || eventHasRetainedContent(*event) {
		event.Content = &ContentInfo{
			Retention: ContentRetentionDeidentified,
			Included:  true,
			Redacted:  true,
		}
	}
	return changed
}

func eventHasRetainedContent(event Event) bool {
	if event.Message != "" {
		return true
	}
	if event.Prompt != nil && event.Prompt.Text != "" {
		return true
	}
	if event.Command != nil && (event.Command.Command != "" || event.Command.Output != "") {
		return true
	}
	if event.File != nil && event.File.Diff != "" {
		return true
	}
	if event.Tool != nil && event.Tool.Command != "" {
		return true
	}
	if event.Approval != nil && event.Approval.Reason != "" {
		return true
	}
	if event.Policy != nil && event.Policy.Reason != "" {
		return true
	}
	if event.Meeting != nil && (event.Meeting.Title != "" || len(event.Meeting.Participants) > 0) {
		return true
	}
	if event.GenAI != nil {
		if event.GenAI.Input != nil && event.GenAI.Input.Messages != nil {
			return true
		}
		if event.GenAI.Output != nil && event.GenAI.Output.Messages != nil {
			return true
		}
		if event.GenAI.SystemInstructions != nil {
			return true
		}
		if event.GenAI.Tool != nil && (event.GenAI.Tool.Description != "" || event.GenAI.Tool.Definitions != nil || (event.GenAI.Tool.Call != nil && (event.GenAI.Tool.Call.Arguments != nil || event.GenAI.Tool.Call.Result != nil))) {
			return true
		}
		if event.GenAI.Retrieval != nil && (event.GenAI.Retrieval.QueryText != "" || event.GenAI.Retrieval.Documents != nil) {
			return true
		}
	}
	return false
}

func (d *Deidentifier) deidentifyGenAI(sessionKey string, g *GenAIInfo) (*GenAIInfo, bool) {
	if g == nil {
		return nil, false
	}
	out := *g
	changed := false
	if g.Input != nil && g.Input.Messages != nil {
		in := *g.Input
		if next, ok := d.deidentifyValueWithSkip(sessionKey, g.Input.Messages, deidentifyMessageEnvelopeKeys); ok {
			in.Messages = next
			out.Input = &in
			changed = true
		}
	}
	if g.Output != nil && g.Output.Messages != nil {
		o := *g.Output
		if next, ok := d.deidentifyValueWithSkip(sessionKey, g.Output.Messages, deidentifyMessageEnvelopeKeys); ok {
			o.Messages = next
			out.Output = &o
			changed = true
		}
	}
	if g.SystemInstructions != nil {
		if next, ok := d.deidentifyValueWithSkip(sessionKey, g.SystemInstructions, deidentifyMessageEnvelopeKeys); ok {
			out.SystemInstructions = next
			changed = true
		}
	}
	if g.Evaluation != nil && g.Evaluation.Explanation != "" {
		ev := *g.Evaluation
		if next, ok := d.DeidentifyString(sessionKey, ev.Explanation); ok {
			ev.Explanation = next
			out.Evaluation = &ev
			changed = true
		}
	}
	if g.Retrieval != nil {
		ret := *g.Retrieval
		retChanged := false
		if ret.QueryText != "" {
			if next, ok := d.DeidentifyString(sessionKey, ret.QueryText); ok {
				ret.QueryText = next
				retChanged = true
			}
		}
		if ret.Documents != nil {
			if next, ok := d.deidentifyValueWithSkip(sessionKey, ret.Documents, nil); ok {
				ret.Documents = next
				retChanged = true
			}
		}
		if retChanged {
			out.Retrieval = &ret
			changed = true
		}
	}
	if g.Tool != nil {
		tool := *g.Tool
		toolChanged := false
		if tool.Description != "" {
			if next, ok := d.DeidentifyString(sessionKey, tool.Description); ok {
				tool.Description = next
				toolChanged = true
			}
		}
		if tool.Definitions != nil {
			if next, ok := d.deidentifyValueWithSkip(sessionKey, tool.Definitions, nil); ok {
				tool.Definitions = next
				toolChanged = true
			}
		}
		if tool.Call != nil {
			call := *tool.Call
			callChanged := false
			// Tool call arguments and results hold arbitrary runtime/business payloads: do not
			// skip keys like "name", "path", or "title" inside them.
			if call.Arguments != nil {
				if next, ok := d.deidentifyValueWithSkip(sessionKey, call.Arguments, nil); ok {
					call.Arguments = next
					callChanged = true
				}
			}
			if call.Result != nil {
				if next, ok := d.deidentifyValueWithSkip(sessionKey, call.Result, nil); ok {
					call.Result = next
					callChanged = true
				}
			}
			if callChanged {
				tool.Call = &call
				toolChanged = true
			}
		}
		if toolChanged {
			out.Tool = &tool
			changed = true
		}
	}
	if !changed {
		return g, false
	}
	return &out, true
}

// deidentifyMessageEnvelopeKeys are structural keys on OpenTelemetry GenAI message/part wrappers
// (never business payload keys like "name", "path", or "title").
var deidentifyMessageEnvelopeKeys = map[string]bool{
	"role": true,
	"type": true,
}

// deidentifyRawTopLevelKeys are top-level envelope metadata keys in event.Raw that carry
// routing/telemetry identifiers rather than business payload content.
var deidentifyRawTopLevelKeys = map[string]bool{
	"event_id": true, "session_id": true, "conversation_id": true,
	"trace_id": true, "span_id": true, "parent_span_id": true,
	"tool_use_id": true, "tool_call_id": true, "call_id": true, "request_id": true,
	"role": true, "type": true, "model": true, "harness": true, "kind": true,
	"action": true, "category": true, "timestamp": true,
	"cwd": true, "working_directory": true, "retention": true, "hash": true,
}

// deidentifyNestedEnvelopeKeys are strictly telemetry-correlation keys skipped at nested depths
// inside event.Raw; user/business keys such as "name", "path", "title", "id", and "status" are
// intentionally NOT skipped.
var deidentifyNestedEnvelopeKeys = map[string]bool{
	"session_id": true, "conversation_id": true,
	"trace_id": true, "span_id": true, "parent_span_id": true,
	"tool_use_id": true, "tool_call_id": true, "call_id": true,
	"role": true, "type": true, "model": true, "harness": true,
}

// DeidentifyValue recursively de-identifies arbitrary structured values (strings, maps, slices,
// byte slices, CleanedValue, and JSON-marshalable types) for external callers such as OTLP
// processors. Only telemetry correlation keys are skipped.
func (d *Deidentifier) DeidentifyValue(sessionKey string, value interface{}) (interface{}, bool) {
	if d == nil {
		return value, false
	}
	return d.deidentifyValueWithSkip(sessionKey, value, deidentifyNestedEnvelopeKeys)
}

func (d *Deidentifier) deidentifyRawMap(sessionKey string, input map[string]interface{}, depth int) (map[string]interface{}, bool) {
	if len(input) == 0 {
		return input, false
	}
	skipKeys := deidentifyNestedEnvelopeKeys
	if depth == 0 {
		skipKeys = deidentifyRawTopLevelKeys
	}
	var out map[string]interface{}
	changed := false
	for k, v := range input {
		if skipKeys[strings.ToLower(k)] {
			if out != nil {
				out[k] = v
			}
			continue
		}
		var next interface{}
		var ok bool
		if sub, isMap := v.(map[string]interface{}); isMap {
			next, ok = d.deidentifyRawMap(sessionKey, sub, depth+1)
		} else {
			next, ok = d.deidentifyValueWithSkip(sessionKey, v, deidentifyNestedEnvelopeKeys)
		}
		if ok {
			if out == nil {
				out = make(map[string]interface{}, len(input))
				for ek, ev := range input {
					out[ek] = ev
				}
			}
			out[k] = next
			changed = true
		} else if out != nil {
			out[k] = v
		}
	}
	if !changed {
		return input, false
	}
	return out, true
}

func (d *Deidentifier) deidentifyMapWithSkip(sessionKey string, input map[string]interface{}, skipKeys map[string]bool) (map[string]interface{}, bool) {
	if len(input) == 0 {
		return input, false
	}
	var out map[string]interface{}
	changed := false
	for k, v := range input {
		if len(skipKeys) > 0 && skipKeys[strings.ToLower(k)] {
			if out != nil {
				out[k] = v
			}
			continue
		}
		next, ok := d.deidentifyValueWithSkip(sessionKey, v, skipKeys)
		if ok {
			if out == nil {
				out = make(map[string]interface{}, len(input))
				for ek, ev := range input {
					out[ek] = ev
				}
			}
			out[k] = next
			changed = true
		} else if out != nil {
			out[k] = v
		}
	}
	if !changed {
		return input, false
	}
	return out, true
}

func (d *Deidentifier) deidentifySliceWithSkip(sessionKey string, input []interface{}, skipKeys map[string]bool) ([]interface{}, bool) {
	if len(input) == 0 {
		return input, false
	}
	var out []interface{}
	changed := false
	for i, v := range input {
		next, ok := d.deidentifyValueWithSkip(sessionKey, v, skipKeys)
		if ok {
			if out == nil {
				out = make([]interface{}, len(input))
				copy(out, input)
			}
			out[i] = next
			changed = true
		}
	}
	if !changed {
		return input, false
	}
	return out, true
}

func (d *Deidentifier) deidentifyValueWithSkip(sessionKey string, value interface{}, skipKeys map[string]bool) (interface{}, bool) {
	switch typed := value.(type) {
	case nil:
		return nil, false
	case string:
		return d.DeidentifyString(sessionKey, typed)
	case []byte:
		if len(typed) == 0 {
			return typed, false
		}
		if next, ok := d.DeidentifyString(sessionKey, string(typed)); ok {
			return []byte(next), true
		}
		return typed, false
	case CleanedValue:
		next, ok := d.deidentifyValueWithSkip(sessionKey, typed.value, skipKeys)
		if !ok {
			return typed, false
		}
		return CleanedValue{value: next}, true
	case map[string]interface{}:
		return d.deidentifyMapWithSkip(sessionKey, typed, skipKeys)
	case []interface{}:
		return d.deidentifySliceWithSkip(sessionKey, typed, skipKeys)
	case []string:
		var out []string
		changed := false
		for i, s := range typed {
			if next, ok := d.DeidentifyString(sessionKey, s); ok {
				if out == nil {
					out = make([]string, len(typed))
					copy(out, typed)
				}
				out[i] = next
				changed = true
			}
		}
		if !changed {
			return typed, false
		}
		return out, true
	default:
		if _, scalar := jsonScalar(value); scalar {
			return value, false
		}
		// Convert arbitrary typed Go values (structs, typed maps/slices) via jsonValue
		// just like SanitizeMap/sanitizeField so nothing is silently skipped.
		converted := jsonValue(value)
		if converted == nil {
			return value, false
		}
		next, ok := d.deidentifyValueWithSkip(sessionKey, converted, skipKeys)
		if !ok {
			return value, false
		}
		return next, true
	}
}
