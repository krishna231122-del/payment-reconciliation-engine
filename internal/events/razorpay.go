package events

import (
	"encoding/json"
	"fmt"
)

type RazorpayParser struct{}

type RazorpayPaymentEvent struct {
	Event   string `json:"event"`
	Payload struct {
		Payment struct {
			Entity struct {
				ID       string `json:"id"`
				Amount   int64  `json:"amount"`
				Currency string `json:"currency"`
				Status   string `json:"status"`
			} `json:"entity"`
		} `json:"payment"`
	} `json:"payload"`
}

func (p RazorpayParser) Parse(body []byte) (*PaymentEvent, error) {
	var payload RazorpayPaymentEvent
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("events: failed to parse razorpay payment event: %w", err)
	}
	if payload.Event == "" {
		return nil, ErrInvalidPayload
	}

	payment := payload.Payload.Payment.Entity
	if payment.ID == "" {
		return nil, ErrInvalidPayload
	}

	return &PaymentEvent{
		Provider:  "razorpay",
		PaymentID: payment.ID,
		EventType: payload.Event,
		Status:    payment.Status,
		Amount:    payment.Amount,
		Currency:  payment.Currency,
	}, nil
}
