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

func TestNewVerifier(t *testing.T) {
	t.Parallel()

	if _, err := NewVerifier(""); !errors.Is(err, ErrMissingSecret) {
		t.Fatalf("expected ErrMissingSecret, got %v", err)
	}
	if _, err := NewVerifier("", ""); !errors.Is(err, ErrMissingSecret) {
		t.Fatalf("expected ErrMissingSecret for empty secrets, got %v", err)
	}
}

func TestVerifyAndSign(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_750_000_000, 0)
	payload := []byte(`{"id":"evt_123","type":"payment.captured","amount":2500}`)

	v, err := NewVerifier("whsec_primary", "whsec_old")
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	v.Now = func() time.Time { return now }

	t.Run("valid primary signature", func(t *testing.T) {
		header := v.Sign(payload, now.Add(-2*time.Minute))
		if err := v.Verify(header, payload); err != nil {
			t.Fatalf("expected valid signature, got %v", err)
		}
	})

	t.Run("valid rotated secret and extra version tag ignored", func(t *testing.T) {
		ts := now.Add(-time.Minute).Unix()
		mac := hmac.New(sha256.New, []byte("whsec_old"))
		mac.Write([]byte(fmt.Sprintf("%d.", ts)))
		mac.Write(payload)
		header := fmt.Sprintf("t=%d, v0=deadbeef, v1=%s", ts, hex.EncodeToString(mac.Sum(nil)))

		if err := v.Verify(header, payload); err != nil {
			t.Fatalf("expected rotated secret to pass, got %v", err)
		}
	})

	t.Run("multiple v1 signatures accepts valid one", func(t *testing.T) {
		ts := now.Unix()
		wrong := hex.EncodeToString(make([]byte, sha256.Size))
		valid := v.Sign(payload, now)
		header := fmt.Sprintf("t=%d,v1=%s,%s", ts, wrong, valid[len(fmt.Sprintf("t=%d,", ts)):])
		if err := v.Verify(header, payload); err != nil {
			t.Fatalf("expected second v1 signature to pass, got %v", err)
		}
	})

	t.Run("tampered payload fails", func(t *testing.T) {
		header := v.Sign(payload, now)
		if err := v.Verify(header, []byte(`{"id":"evt_123","amount":9999}`)); !errors.Is(err, ErrSignatureMismatch) {
			t.Fatalf("expected ErrSignatureMismatch, got %v", err)
		}
	})

	t.Run("expired and future timestamps fail", func(t *testing.T) {
		if err := v.Verify(v.Sign(payload, now.Add(-6*time.Minute)), payload); !errors.Is(err, ErrTimestampExpired) {
			t.Fatalf("expected ErrTimestampExpired for past timestamp, got %v", err)
		}
		if err := v.Verify(v.Sign(payload, now.Add(6*time.Minute)), payload); !errors.Is(err, ErrTimestampExpired) {
			t.Fatalf("expected ErrTimestampExpired for future timestamp, got %v", err)
		}
	})

	t.Run("extreme future timestamp does not overflow", func(t *testing.T) {
		ts := int64(9_223_372_036_854_775_000)
		mac := hmac.New(sha256.New, []byte("whsec_primary"))
		mac.Write([]byte(fmt.Sprintf("%d.", ts)))
		mac.Write(payload)
		header := fmt.Sprintf("t=%d,v1=%s", ts, hex.EncodeToString(mac.Sum(nil)))

		if err := v.Verify(header, payload); !errors.Is(err, ErrTimestampExpired) {
			t.Fatalf("expected ErrTimestampExpired, got %v", err)
		}
	})

	t.Run("missing and malformed headers", func(t *testing.T) {
		cases := []struct {
			name   string
			header string
			want   error
		}{
			{"empty", "   ", ErrMissingSignature},
			{"missing equals", "invalid_token", ErrInvalidSignature},
			{"missing timestamp", "v1=" + hex.EncodeToString(make([]byte, sha256.Size)), ErrInvalidSignature},
			{"non-numeric timestamp", "t=abc,v1=" + hex.EncodeToString(make([]byte, sha256.Size)), ErrInvalidSignature},
			{"conflicting timestamps", fmt.Sprintf("t=%d,t=%d,v1=%s", now.Unix(), now.Unix()+1, hex.EncodeToString(make([]byte, sha256.Size))), ErrInvalidSignature},
			{"missing v1", fmt.Sprintf("t=%d", now.Unix()), ErrInvalidSignature},
			{"bad hex", fmt.Sprintf("t=%d,v1=zzzz", now.Unix()), ErrInvalidSignature},
			{"wrong digest length", fmt.Sprintf("t=%d,v1=abcd", now.Unix()), ErrInvalidSignature},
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

func TestProviderRegistryAndVerifyRequest(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_750_000_000, 0)
	payload := []byte(`{"id":"evt_999"}`)

	stripeVerifier, err := NewVerifier("stripe_sec")
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	stripeVerifier.Header = "Stripe-Signature"
	stripeVerifier.Now = func() time.Time { return now }

	reg := ProviderRegistry{
		"Stripe": stripeVerifier,
	}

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
