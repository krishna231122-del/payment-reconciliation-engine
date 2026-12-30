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
	"time"
)

const (
	SignatureHeader  = "X-Webhook-Signature"
	DefaultTolerance = 5 * time.Minute
)

var (
	ErrMissingSecret       = errors.New("webhook: missing signing secret")
	ErrMissingSignature    = errors.New("webhook: missing signature header")
	ErrInvalidSignature    = errors.New("webhook: invalid signature format")
	ErrTimestampExpired    = errors.New("webhook: timestamp expired")
	ErrSignatureMismatch   = errors.New("webhook: signature mismatch")
	ErrUnsupportedProvider = errors.New("webhook: unsupported provider")
)

type Verifier struct {
	secrets   []string
	Header    string
	Tolerance time.Duration
	Now       func() time.Time
}

func NewVerifier(secret string, rotatedSecrets ...string) (*Verifier, error) {
	var secrets []string
	for _, s := range append([]string{secret}, rotatedSecrets...) {
		if s != "" {
			secrets = append(secrets, s)
		}
	}
	if len(secrets) == 0 {
		return nil, ErrMissingSecret
	}

	return &Verifier{
		secrets:   secrets,
		Header:    SignatureHeader,
		Tolerance: DefaultTolerance,
		Now:       time.Now,
	}, nil
}

func (v *Verifier) VerifyRequest(r *http.Request, body []byte) error {
	if r == nil {
		return ErrMissingSignature
	}
	headerName := v.Header
	if headerName == "" {
		headerName = SignatureHeader
	}
	return v.Verify(r.Header.Get(headerName), body)
}

func (v *Verifier) Verify(header string, body []byte) error {
	if strings.TrimSpace(header) == "" {
		return ErrMissingSignature
	}

	ts, sigs, err := parseHeader(header)
	if err != nil {
		return err
	}

	nowFn := v.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	tolerance := v.Tolerance
	if tolerance <= 0 {
		tolerance = DefaultTolerance
	}

	now := nowFn()
	tsTime := time.Unix(ts, 0)
	if tsTime.Before(now.Add(-tolerance)) || tsTime.After(now.Add(tolerance)) {
		return ErrTimestampExpired
	}

	for _, secret := range v.secrets {
		expected := computeSHA256HMAC(secret, ts, body)
		for _, sig := range sigs {
			if hmac.Equal(expected, sig) {
				return nil
			}
		}
	}
	return ErrSignatureMismatch
}

func (v *Verifier) Sign(body []byte, ts time.Time) string {
	unixTS := ts.Unix()
	mac := computeSHA256HMAC(v.secrets[0], unixTS, body)
	return fmt.Sprintf("t=%d,v1=%s", unixTS, hex.EncodeToString(mac))
}

func computeSHA256HMAC(secret string, ts int64, body []byte) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(ts, 10) + "."))
	mac.Write(body)
	return mac.Sum(nil)
}

func parseHeader(header string) (int64, [][]byte, error) {
	var ts int64
	var sigs [][]byte

	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		key, val, ok := strings.Cut(part, "=")
		if !ok {
			return 0, nil, ErrInvalidSignature
		}

		switch strings.TrimSpace(key) {
		case "t":
			parsed, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64)
			if err != nil || parsed <= 0 {
				return 0, nil, ErrInvalidSignature
			}
			if ts != 0 && parsed != ts {
				return 0, nil, ErrInvalidSignature
			}
			ts = parsed
		case "v1":
			decoded, err := hex.DecodeString(strings.TrimSpace(val))
			if err != nil || len(decoded) != sha256.Size {
				return 0, nil, ErrInvalidSignature
			}
			sigs = append(sigs, decoded)
		}
	}

	if ts == 0 || len(sigs) == 0 {
		return 0, nil, ErrInvalidSignature
	}
	return ts, sigs, nil
}

type ProviderRegistry map[string]*Verifier

func (r ProviderRegistry) VerifyRequest(provider string, req *http.Request, body []byte) error {
	target := strings.ToLower(strings.TrimSpace(provider))
	for name, v := range r {
		if strings.ToLower(strings.TrimSpace(name)) == target && v != nil {
			return v.VerifyRequest(req, body)
		}
	}
	return fmt.Errorf("%w: %q", ErrUnsupportedProvider, provider)
}
