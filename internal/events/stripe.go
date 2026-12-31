package events

import (
	"encoding/json"
	"fmt"
)

type StripeParser struct{}

type StripePaymentEvent struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	Data struct {
		Payment struct {
			Entity struct {
				ID       string `json:"id"`
				Status   string `json:"status"`
				Amount   int64  `json:"amount"`
				Currency string `json:"currency"`
			} `json:"entity"`
		} `json:"payment"`
	} `json:"data"`
}

func (p StripeParser) Parse(body []byte) (*PaymentEvent, error) {
	var event StripePaymentEvent
	if err := json.Unmarshal(body, &event); err != nil {
		return nil, fmt.Errorf("events: failed to parse stripe payment event: %w", err)
	}
	if event.ID == "" || event.Type == "" {
		return nil, ErrInvalidPayload
	}

	payment := event.Data.Payment.Entity
	if payment.ID == "" {
		return nil, ErrInvalidPayload
	}

	return &PaymentEvent{
		Provider:        "stripe",
		ProviderEventID: event.ID,
		PaymentID:       payment.ID,
		EventType:       event.Type,
		Status:          payment.Status,
		Amount:          payment.Amount,
		Currency:        payment.Currency,
	}, nil
}
