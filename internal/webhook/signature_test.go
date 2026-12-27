package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestNewVerifierValidation(t *testing.T) {
	t.Parallel()

	if _, err := NewVerifier(VerifierConfig{}); !errors.Is(err, ErrMissingSecret) {
		t.Fatalf("expected ErrMissingSecret, got %v", err)
	}
	if _, err := NewVerifier(VerifierConfig{Secrets: []string{""}}); !errors.Is(err, ErrMissingSecret) {
		t.Fatalf("expected ErrMissingSecret for empty secret, got %v", err)
	}
	if _, err := NewVerifier(VerifierConfig{Secrets: []string{"s"}, Scheme: "unknown"}); !errors.Is(err, ErrInvalidSignatureFormat) {
		t.Fatalf("expected ErrInvalidSignatureFormat, got %v", err)
	}
	if _, err := NewVerifier(VerifierConfig{Secrets: []string{"s"}, Tolerance: -time.Second}); !errors.Is(err, ErrInvalidTimestamp) {
		t.Fatalf("expected ErrInvalidTimestamp for negative tolerance, got %v", err)
	}
}

func TestTimestampedHMACVerification(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_750_000_000, 0)
	payload := []byte(`{"id":"evt_123","type":"payment.captured","amount":2500}`)

	v, err := NewVerifier(VerifierConfig{
		Secrets:   []string{"whsec_primary", "whsec_old"},
		Tolerance: 5 * time.Minute,
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	t.Run("valid primary signature", func(t *testing.T) {
		header := v.Sign(payload, now.Add(-2*time.Minute))
		if err := v.Verify(header, payload); err != nil {
			t.Fatalf("expected valid signature, got %v", err)
		}
	})

	t.Run("valid rotated secondary secret and unknown version tag ignored", func(t *testing.T) {
		ts := now.Add(-time.Minute).Unix()
		mac := hmac.New(sha256.New, []byte("whsec_old"))
		mac.Write([]byte(fmt.Sprintf("%d.", ts)))
		mac.Write(payload)
		header := fmt.Sprintf("t=%d, v0=deadbeef, v1=%s", ts, hex.EncodeToString(mac.Sum(nil)))

		if err := v.Verify(header, payload); err != nil {
			t.Fatalf("expected rotated secret to validate, got %v", err)
		}
	})

	t.Run("multiple v1 signatures accepts valid one", func(t *testing.T) {
		ts := now.Unix()
		wrong := hex.EncodeToString(make([]byte, sha256.Size))
		valid := v.Sign(payload, now)
		header := fmt.Sprintf("t=%d,v1=%s,%s", ts, wrong, valid[len(fmt.Sprintf("t=%d,", ts)):])
		if err := v.Verify(header, payload); err != nil {
			t.Fatalf("expected second v1 signature to succeed, got %v", err)
		}
	})

	t.Run("tampered payload fails", func(t *testing.T) {
		header := v.Sign(payload, now)
		if err := v.Verify(header, []byte(`{"id":"evt_123","amount":9999}`)); !errors.Is(err, ErrSignatureMismatch) {
			t.Fatalf("expected ErrSignatureMismatch, got %v", err)
		}
	})

	t.Run("expired past timestamp fails", func(t *testing.T) {
		header := v.Sign(payload, now.Add(-6*time.Minute))
		if err := v.Verify(header, payload); !errors.Is(err, ErrTimestampExpired) {
			t.Fatalf("expected ErrTimestampExpired, got %v", err)
		}
	})

	t.Run("future timestamp beyond tolerance fails", func(t *testing.T) {
		header := v.Sign(payload, now.Add(6*time.Minute))
		if err := v.Verify(header, payload); !errors.Is(err, ErrTimestampExpired) {
			t.Fatalf("expected ErrTimestampExpired, got %v", err)
		}
	})

	t.Run("extreme future timestamp does not overflow duration check", func(t *testing.T) {
		ts := int64(9_223_372_036_854_775_000)
		mac := hmac.New(sha256.New, []byte("whsec_primary"))
		mac.Write([]byte(fmt.Sprintf("%d.", ts)))
		mac.Write(payload)
		header := fmt.Sprintf("t=%d,v1=%s", ts, hex.EncodeToString(mac.Sum(nil)))

		if err := v.Verify(header, payload); !errors.Is(err, ErrTimestampExpired) {
			t.Fatalf("expected ErrTimestampExpired for overflow attempt, got %v", err)
		}
	})

	t.Run("missing and malformed headers", func(t *testing.T) {
		cases := []struct {
			name   string
			header string
			want   error
		}{
			{"empty", "   ", ErrMissingSignature},
			{"missing equals", "invalid_token", ErrInvalidSignatureFormat},
			{"missing timestamp", "v1=" + hex.EncodeToString(make([]byte, sha256.Size)), ErrInvalidTimestamp},
			{"non-numeric timestamp", "t=abc,v1=" + hex.EncodeToString(make([]byte, sha256.Size)), ErrInvalidTimestamp},
			{"conflicting timestamps", fmt.Sprintf("t=%d,t=%d,v1=%s", now.Unix(), now.Unix()+1, hex.EncodeToString(make([]byte, sha256.Size))), ErrInvalidTimestamp},
			{"missing v1", fmt.Sprintf("t=%d", now.Unix()), ErrInvalidSignatureFormat},
			{"bad hex", fmt.Sprintf("t=%d,v1=zzzz", now.Unix()), ErrInvalidSignatureFormat},
			{"wrong digest length", fmt.Sprintf("t=%d,v1=abcd", now.Unix()), ErrInvalidSignatureFormat},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				if err := v.Verify(tc.header, payload); !errors.Is(err, tc.want) {
					t.Fatalf("header %q: expected %v, got %v", tc.header, tc.want, err)
				}
			})
		}
	})
}

func TestRawHMACVerification(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_750_000_000, 0)
	payload := []byte(`{"event":"settlement.posted"}`)

	t.Run("plain and sha256-prefixed raw signature without timestamp", func(t *testing.T) {
		v, err := NewVerifier(VerifierConfig{
			Secrets: []string{"raw_secret"},
			Scheme:  SchemeRawHMAC,
			Now:     func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}

		mac := hmac.New(sha256.New, []byte("raw_secret"))
		mac.Write(payload)
		hexSig := hex.EncodeToString(mac.Sum(nil))

		if err := v.Verify(hexSig, payload); err != nil {
			t.Fatalf("plain hex verification failed: %v", err)
		}
		if err := v.Verify("SHA256="+hexSig, payload); err != nil {
			t.Fatalf("prefixed hex verification failed: %v", err)
		}
		if err := v.Verify(v.Sign(payload, now), payload); err != nil {
			t.Fatalf("Sign output verification failed: %v", err)
		}
	})

	t.Run("raw hmac requiring separate timestamp header", func(t *testing.T) {
		v, err := NewVerifier(VerifierConfig{
			Secrets:          []string{"raw_secret"},
			Scheme:           SchemeRawHMAC,
			RequireTimestamp: true,
			Tolerance:        2 * time.Minute,
			Now:              func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}

		req := httptest.NewRequest(http.MethodPost, "/webhooks/generic", nil)
		req.Header.Set(DefaultSignatureHeader, v.Sign(payload, now))
		if err := v.VerifyRequest(req, payload); !errors.Is(err, ErrInvalidTimestamp) {
			t.Fatalf("expected ErrInvalidTimestamp when timestamp header missing, got %v", err)
		}

		req.Header.Set(DefaultTimestampHeader, fmt.Sprintf("%d", now.Unix()))
		if err := v.VerifyRequest(req, payload); err != nil {
			t.Fatalf("expected valid VerifyRequest with timestamp header, got %v", err)
		}

		req.Header.Set(DefaultTimestampHeader, fmt.Sprintf("%d", now.Add(-5*time.Minute).Unix()))
		if err := v.VerifyRequest(req, payload); !errors.Is(err, ErrTimestampExpired) {
			t.Fatalf("expected ErrTimestampExpired, got %v", err)
		}
	})
}

func TestProviderRegistryAndVerifyRequest(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_750_000_000, 0)
	payload := []byte(`{"id":"evt_999"}`)

	stripeVerifier, err := NewVerifier(VerifierConfig{
		Secrets:         []string{"stripe_sec"},
		SignatureHeader: "Stripe-Signature",
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	reg := NewProviderRegistry(map[string]*Verifier{
		"Stripe": stripeVerifier,
	})

	req := httptest.NewRequest(http.MethodPost, "/webhooks/stripe", nil)
	req.Header.Set("Stripe-Signature", stripeVerifier.Sign(payload, now))

	if err := reg.VerifyRequest("  stripe ", req, payload); err != nil {
		t.Fatalf("expected case-insensitive registry match, got %v", err)
	}
	if err := reg.VerifyRequest("adyen", req, payload); !errors.Is(err, ErrUnsupportedProvider) {
		t.Fatalf("expected ErrUnsupportedProvider, got %v", err)
	}
	if err := stripeVerifier.VerifyRequest(nil, payload); !errors.Is(err, ErrMissingSignature) {
		t.Fatalf("expected ErrMissingSignature for nil request, got %v", err)
	}
}
