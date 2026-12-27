package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultSignatureHeader = "X-Webhook-Signature"
	DefaultTimestampHeader = "X-Webhook-Timestamp"
	DefaultTolerance       = 5 * time.Minute
)

var (
	ErrMissingSecret          = errors.New("webhook: missing signing secret")
	ErrMissingSignature       = errors.New("webhook: missing signature header")
	ErrInvalidSignatureFormat = errors.New("webhook: invalid signature format")
	ErrInvalidTimestamp       = errors.New("webhook: invalid timestamp")
	ErrTimestampExpired       = errors.New("webhook: timestamp outside tolerance window")
	ErrSignatureMismatch      = errors.New("webhook: signature mismatch")
	ErrUnsupportedProvider    = errors.New("webhook: unsupported provider")
)

type SignatureScheme string

const (
	SchemeTimestampedHMAC SignatureScheme = "timestamped_hmac"
	SchemeRawHMAC         SignatureScheme = "raw_hmac"
)

type VerifierConfig struct {
	Secrets               []string
	Scheme                SignatureScheme
	SignatureHeader       string
	TimestampHeader       string
	Tolerance             time.Duration
	DisableTimestampCheck bool
	RequireTimestamp      bool
	Now                   func() time.Time
}

type Verifier struct {
	secrets               [][]byte
	scheme                SignatureScheme
	signatureHeader       string
	timestampHeader       string
	tolerance             time.Duration
	disableTimestampCheck bool
	requireTimestamp      bool
	now                   func() time.Time
}

func NewVerifier(cfg VerifierConfig) (*Verifier, error) {
	secrets := make([][]byte, 0, len(cfg.Secrets))
	for _, s := range cfg.Secrets {
		if s != "" {
			secrets = append(secrets, []byte(s))
		}
	}
	if len(secrets) == 0 {
		return nil, ErrMissingSecret
	}

	scheme := cfg.Scheme
	if scheme == "" {
		scheme = SchemeTimestampedHMAC
	}
	if scheme != SchemeTimestampedHMAC && scheme != SchemeRawHMAC {
		return nil, fmt.Errorf("%w: unknown scheme %q", ErrInvalidSignatureFormat, scheme)
	}

	if cfg.Tolerance < 0 {
		return nil, fmt.Errorf("%w: tolerance must be non-negative", ErrInvalidTimestamp)
	}
	tolerance := cfg.Tolerance
	if tolerance == 0 {
		tolerance = DefaultTolerance
	}

	sigHeader := strings.TrimSpace(cfg.SignatureHeader)
	if sigHeader == "" {
		sigHeader = DefaultSignatureHeader
	}

	tsHeader := strings.TrimSpace(cfg.TimestampHeader)
	if tsHeader == "" {
		tsHeader = DefaultTimestampHeader
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	requireTS := cfg.RequireTimestamp
	if scheme == SchemeTimestampedHMAC {
		requireTS = true
	}

	return &Verifier{
		secrets:               secrets,
		scheme:                scheme,
		signatureHeader:       sigHeader,
		timestampHeader:       tsHeader,
		tolerance:             tolerance,
		disableTimestampCheck: cfg.DisableTimestampCheck,
		requireTimestamp:      requireTS,
		now:                   nowFn,
	}, nil
}

func (v *Verifier) Verify(signatureHeader string, payload []byte) error {
	return v.VerifyWithTimestamp(signatureHeader, "", payload)
}

func (v *Verifier) VerifyRequest(r *http.Request, payload []byte) error {
	if r == nil {
		return ErrMissingSignature
	}
	sigHeader := r.Header.Get(v.signatureHeader)
	tsHeader := r.Header.Get(v.timestampHeader)
	return v.VerifyWithTimestamp(sigHeader, tsHeader, payload)
}

func (v *Verifier) VerifyWithTimestamp(signatureHeader, timestampHeader string, payload []byte) error {
	signatureHeader = strings.TrimSpace(signatureHeader)
	if signatureHeader == "" {
		return ErrMissingSignature
	}

	ts, candidates, err := v.parseAndValidateTimestamp(signatureHeader, strings.TrimSpace(timestampHeader))
	if err != nil {
		return err
	}

	if !v.verifyAnyMAC(ts, payload, candidates) {
		return ErrSignatureMismatch
	}
	return nil
}

func (v *Verifier) Sign(payload []byte, ts time.Time) string {
	unixTS := ts.Unix()
	if v.scheme == SchemeTimestampedHMAC {
		mac := computeHMAC(v.secrets[0], &unixTS, payload)
		return fmt.Sprintf("t=%d,v1=%s", unixTS, hex.EncodeToString(mac))
	}

	var tsPtr *int64
	if v.requireTimestamp {
		tsPtr = &unixTS
	}
	mac := computeHMAC(v.secrets[0], tsPtr, payload)
	return "sha256=" + hex.EncodeToString(mac)
}

func (v *Verifier) parseAndValidateTimestamp(signatureHeader, timestampHeader string) (*int64, [][]byte, error) {
	switch v.scheme {
	case SchemeTimestampedHMAC:
		ts, candidates, err := parseTimestampedHeader(signatureHeader)
		if err != nil {
			return nil, nil, err
		}
		if err := v.checkTimestampWindow(ts); err != nil {
			return nil, nil, err
		}
		return &ts, candidates, nil

	case SchemeRawHMAC:
		candidates, err := parseRawHeader(signatureHeader)
		if err != nil {
			return nil, nil, err
		}
		if timestampHeader == "" {
			if v.requireTimestamp {
				return nil, nil, ErrInvalidTimestamp
			}
			return nil, candidates, nil
		}
		ts, err := parseUnixTimestamp(timestampHeader)
		if err != nil {
			return nil, nil, err
		}
		if err := v.checkTimestampWindow(ts); err != nil {
			return nil, nil, err
		}
		return &ts, candidates, nil

	default:
		return nil, nil, ErrInvalidSignatureFormat
	}
}

func (v *Verifier) checkTimestampWindow(ts int64) error {
	if v.disableTimestampCheck {
		return nil
	}
	now := v.now()
	tsTime := time.Unix(ts, 0)
	if tsTime.Before(now.Add(-v.tolerance)) || tsTime.After(now.Add(v.tolerance)) {
		return ErrTimestampExpired
	}
	return nil
}

func (v *Verifier) verifyAnyMAC(ts *int64, payload []byte, candidates [][]byte) bool {
	for _, secret := range v.secrets {
		expected := computeHMAC(secret, ts, payload)
		for _, candidate := range candidates {
			if hmac.Equal(expected, candidate) {
				return true
			}
		}
	}
	return false
}

func computeHMAC(secret []byte, ts *int64, payload []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	if ts != nil {
		var buf [32]byte
		prefix := strconv.AppendInt(buf[:0], *ts, 10)
		prefix = append(prefix, '.')
		mac.Write(prefix)
	}
	mac.Write(payload)
	return mac.Sum(nil)
}

func parseTimestampedHeader(header string) (int64, [][]byte, error) {
	parts := strings.Split(header, ",")
	var (
		hasTS      bool
		ts         int64
		candidates [][]byte
	)

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		key, val, ok := strings.Cut(part, "=")
		if !ok {
			return 0, nil, ErrInvalidSignatureFormat
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)

		switch key {
		case "t":
			parsedTS, err := parseUnixTimestamp(val)
			if err != nil {
				return 0, nil, err
			}
			if hasTS && parsedTS != ts {
				return 0, nil, ErrInvalidTimestamp
			}
			ts = parsedTS
			hasTS = true
		case "v1":
			decoded, err := decodeHexSignature(val)
			if err != nil {
				return 0, nil, err
			}
			candidates = append(candidates, decoded)
		}
	}

	if !hasTS {
		return 0, nil, ErrInvalidTimestamp
	}
	if len(candidates) == 0 {
		return 0, nil, ErrInvalidSignatureFormat
	}
	return ts, candidates, nil
}

func parseRawHeader(header string) ([][]byte, error) {
	val := strings.TrimSpace(header)
	if len(val) >= 7 && strings.EqualFold(val[:7], "sha256=") {
		val = strings.TrimSpace(val[7:])
	}
	decoded, err := decodeHexSignature(val)
	if err != nil {
		return nil, err
	}
	return [][]byte{decoded}, nil
}

func parseUnixTimestamp(raw string) (int64, error) {
	if raw == "" {
		return 0, ErrInvalidTimestamp
	}
	ts, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || ts <= 0 {
		return 0, ErrInvalidTimestamp
	}
	return ts, nil
}

func decodeHexSignature(raw string) ([]byte, error) {
	if raw == "" {
		return nil, ErrInvalidSignatureFormat
	}
	decoded, err := hex.DecodeString(raw)
	if err != nil || len(decoded) != sha256.Size {
		return nil, ErrInvalidSignatureFormat
	}
	return decoded, nil
}

type ProviderRegistry struct {
	mu        sync.RWMutex
	verifiers map[string]*Verifier
}

func NewProviderRegistry(initial map[string]*Verifier) *ProviderRegistry {
	verifiers := make(map[string]*Verifier, len(initial))
	for provider, verifier := range initial {
		key := normalizeProvider(provider)
		if key != "" && verifier != nil {
			verifiers[key] = verifier
		}
	}
	return &ProviderRegistry{verifiers: verifiers}
}

func (r *ProviderRegistry) Register(provider string, v *Verifier) {
	key := normalizeProvider(provider)
	if key == "" || v == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.verifiers[key] = v
}

func (r *ProviderRegistry) VerifyRequest(provider string, req *http.Request, payload []byte) error {
	key := normalizeProvider(provider)
	r.mu.RLock()
	v, ok := r.verifiers[key]
	r.mu.RUnlock()
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnsupportedProvider, provider)
	}
	return v.VerifyRequest(req, payload)
}

func normalizeProvider(provider string) string {
	return strings.ToLower(strings.TrimSpace(provider))
}
