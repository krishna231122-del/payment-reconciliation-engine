package webhook

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type stubService struct {
	called   bool
	provider string
	body     []byte
	err      error
}

func (s *stubService) ProcessWebhook(_ context.Context, provider string, body []byte) error {
	s.called = true
	s.provider = provider
	s.body = append([]byte(nil), body...)
	return s.err
}

func newTestHandler(t *testing.T, now time.Time, svc Service) (*Handler, *Verifier) {
	t.Helper()
	v, err := NewVerifier("whsec_test")
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	v.Now = func() time.Time { return now }

	reg := ProviderRegistry{
		"stripe": v,
	}
	return NewHandler(reg, svc), v
}

func TestHandleWebhook(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_750_000_000, 0)
	validBody := []byte(`{"id":"evt_1","type":"payment.captured"}`)

	t.Run("accepts valid signed webhook via ServeMux path value", func(t *testing.T) {
		svc := &stubService{}
		h, v := newTestHandler(t, now, svc)

		mux := http.NewServeMux()
		mux.HandleFunc("POST /webhooks/{provider}", h.HandleWebhook)

		req := httptest.NewRequest(http.MethodPost, "/webhooks/stripe", bytes.NewReader(validBody))
		req.Header.Set(SignatureHeader, v.Sign(validBody, now))
		rec := httptest.NewRecorder()

		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusAccepted {
			t.Fatalf("expected 202, got %d (%s)", rec.Code, rec.Body.String())
		}
		if !svc.called || svc.provider != "stripe" || !bytes.Equal(svc.body, validBody) {
			t.Fatalf("unexpected service call: called=%v provider=%q body=%q", svc.called, svc.provider, svc.body)
		}
	})

	t.Run("rejects non-POST method", func(t *testing.T) {
		svc := &stubService{}
		h, _ := newTestHandler(t, now, svc)

		req := httptest.NewRequest(http.MethodGet, "/webhooks/stripe", nil)
		rec := httptest.NewRecorder()
		h.HandleWebhook(rec, req)

		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405, got %d", rec.Code)
		}
	})

	t.Run("rejects missing provider in path", func(t *testing.T) {
		svc := &stubService{}
		h, _ := newTestHandler(t, now, svc)

		req := httptest.NewRequest(http.MethodPost, "/webhooks", bytes.NewReader(validBody))
		rec := httptest.NewRecorder()
		h.HandleWebhook(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
	})

	t.Run("returns 404 for unsupported provider", func(t *testing.T) {
		svc := &stubService{}
		h, v := newTestHandler(t, now, svc)

		req := httptest.NewRequest(http.MethodPost, "/webhooks/unknown", bytes.NewReader(validBody))
		req.Header.Set(SignatureHeader, v.Sign(validBody, now))
		rec := httptest.NewRecorder()
		h.HandleWebhook(rec, req)

		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404, got %d", rec.Code)
		}
		if svc.called {
			t.Fatalf("service must not be called for unsupported provider")
		}
	})

	t.Run("returns 401 for missing, expired, or invalid signature", func(t *testing.T) {
		cases := []struct {
			name   string
			header string
			want   int
		}{
			{"missing", "", http.StatusUnauthorized},
			{"expired", func() string { _, v := newTestHandler(t, now, nil); return v.Sign(validBody, now.Add(-10*time.Minute)) }(), http.StatusUnauthorized},
			{"mismatch", func() string { _, v := newTestHandler(t, now, nil); return v.Sign([]byte(`{"tampered":true}`), now) }(), http.StatusUnauthorized},
			{"malformed", "bad_header", http.StatusBadRequest},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				svc := &stubService{}
				h, _ := newTestHandler(t, now, svc)

				req := httptest.NewRequest(http.MethodPost, "/webhooks/stripe", bytes.NewReader(validBody))
				if tc.header != "" {
					req.Header.Set(SignatureHeader, tc.header)
				}
				rec := httptest.NewRecorder()
				h.HandleWebhook(rec, req)

				if rec.Code != tc.want {
					t.Fatalf("%s: expected %d, got %d", tc.name, tc.want, rec.Code)
				}
				if svc.called {
					t.Fatalf("%s: service must not be called", tc.name)
				}
			})
		}
	})

	t.Run("rejects empty body, oversized body, and invalid JSON", func(t *testing.T) {
		svc := &stubService{}
		h, v := newTestHandler(t, now, svc)

		emptyReq := httptest.NewRequest(http.MethodPost, "/webhooks/stripe", bytes.NewReader(nil))
		emptyRec := httptest.NewRecorder()
		h.HandleWebhook(emptyRec, emptyReq)
		if emptyRec.Code != http.StatusBadRequest {
			t.Fatalf("empty body: expected 400, got %d", emptyRec.Code)
		}

		invalidJSON := []byte(`{not-json`)
		badJSONReq := httptest.NewRequest(http.MethodPost, "/webhooks/stripe", bytes.NewReader(invalidJSON))
		badJSONReq.Header.Set(SignatureHeader, v.Sign(invalidJSON, now))
		badJSONRec := httptest.NewRecorder()
		h.HandleWebhook(badJSONRec, badJSONReq)
		if badJSONRec.Code != http.StatusBadRequest {
			t.Fatalf("invalid json: expected 400, got %d", badJSONRec.Code)
		}

		oversized := bytes.Repeat([]byte("a"), int(DefaultMaxBodyBytes)+1)
		largeReq := httptest.NewRequest(http.MethodPost, "/webhooks/stripe", bytes.NewReader(oversized))
		largeRec := httptest.NewRecorder()
		h.HandleWebhook(largeRec, largeReq)
		if largeRec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized body: expected 413, got %d", largeRec.Code)
		}
	})

	t.Run("maps service errors to appropriate HTTP status codes", func(t *testing.T) {
		cases := []struct {
			name string
			err  error
			want int
		}{
			{"duplicate", ErrDuplicateWebhook, http.StatusOK},
			{"conflict", ErrIdempotencyConflict, http.StatusConflict},
			{"invalid payload", ErrInvalidPayload, http.StatusBadRequest},
			{"internal", errors.New("db down"), http.StatusInternalServerError},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				svc := &stubService{err: tc.err}
				h, v := newTestHandler(t, now, svc)

				req := httptest.NewRequest(http.MethodPost, "/webhooks/stripe", bytes.NewReader(validBody))
				req.Header.Set(SignatureHeader, v.Sign(validBody, now))
				rec := httptest.NewRecorder()
				h.HandleWebhook(rec, req)

				if rec.Code != tc.want {
					t.Fatalf("%s: expected %d, got %d", tc.name, tc.want, rec.Code)
				}
			})
		}
	})

	t.Run("handles nil service safely", func(t *testing.T) {
		h, _ := newTestHandler(t, now, nil)
		req := httptest.NewRequest(http.MethodPost, "/webhooks/stripe", bytes.NewReader(validBody))
		rec := httptest.NewRecorder()
		h.HandleWebhook(rec, req)

		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500, got %d", rec.Code)
		}
	})
}
