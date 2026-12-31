package events

import (
	"encoding/json"
	"errors"
	"testing"
)

var (
	_ Parser = StripeParser{}
	_ Parser = RazorpayParser{}
)

func TestStripeParser(t *testing.T) {
	t.Parallel()

	p := StripeParser{}

	t.Run("parses valid payload", func(t *testing.T) {
		body := []byte(`{
			"id": "evt_123",
			"type": "payment.captured",
			"data": {
				"payment": {
					"entity": {
						"id": "pay_abc",
						"status": "captured",
						"amount": 5000,
						"currency": "USD"
					}
				}
			}
		}`)

		ev, err := p.Parse(body)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ev.Provider != "stripe" || ev.ProviderEventID != "evt_123" || ev.PaymentID != "pay_abc" ||
			ev.EventType != "payment.captured" || ev.Status != "captured" || ev.Amount != 5000 || ev.Currency != "USD" {
			t.Fatalf("unexpected parsed event: %+v", ev)
		}
	})

	t.Run("rejects missing required fields", func(t *testing.T) {
		cases := [][]byte{
			[]byte(`{"type":"payment.captured","data":{"payment":{"entity":{"id":"pay_1"}}}}`),
			[]byte(`{"id":"evt_1","data":{"payment":{"entity":{"id":"pay_1"}}}}`),
			[]byte(`{"id":"evt_1","type":"payment.captured","data":{"payment":{"entity":{}}}}`),
		}
		for _, body := range cases {
			if _, err := p.Parse(body); !errors.Is(err, ErrInvalidPayload) {
				t.Fatalf("expected ErrInvalidPayload for %s, got %v", body, err)
			}
		}
	})

	t.Run("wraps json error", func(t *testing.T) {
		_, err := p.Parse([]byte(`{bad-json`))
		var syntaxErr *json.SyntaxError
		if !errors.As(err, &syntaxErr) {
			t.Fatalf("expected wrapped *json.SyntaxError, got %v", err)
		}
	})
}

func TestRazorpayParser(t *testing.T) {
	t.Parallel()

	p := RazorpayParser{}

	t.Run("parses valid payload", func(t *testing.T) {
		body := []byte(`{
			"event": "payment.captured",
			"payload": {
				"payment": {
					"entity": {
						"id": "pay_rzp_1",
						"amount": 15000,
						"currency": "INR",
						"status": "captured"
					}
				}
			}
		}`)

		ev, err := p.Parse(body)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ev.Provider != "razorpay" || ev.PaymentID != "pay_rzp_1" || ev.EventType != "payment.captured" ||
			ev.Status != "captured" || ev.Amount != 15000 || ev.Currency != "INR" {
			t.Fatalf("unexpected parsed event: %+v", ev)
		}
	})

	t.Run("rejects missing required fields", func(t *testing.T) {
		cases := [][]byte{
			[]byte(`{"payload":{"payment":{"entity":{"id":"pay_1"}}}}`),
			[]byte(`{"event":"payment.captured","payload":{"payment":{"entity":{}}}}`),
		}
		for _, body := range cases {
			if _, err := p.Parse(body); !errors.Is(err, ErrInvalidPayload) {
				t.Fatalf("expected ErrInvalidPayload for %s, got %v", body, err)
			}
		}
	})

	t.Run("wraps json error", func(t *testing.T) {
		_, err := p.Parse([]byte(`{bad-json`))
		var syntaxErr *json.SyntaxError
		if !errors.As(err, &syntaxErr) {
			t.Fatalf("expected wrapped *json.SyntaxError, got %v", err)
		}
	})
}
