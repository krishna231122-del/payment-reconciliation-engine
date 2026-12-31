package events

import "errors"

var (
	ErrInvalidPayload   = errors.New("events: invalid webhook payload")
	ErrUnsupportedEvent = errors.New("events: unsupported event type")
)

type Parser interface {
	Parse(body []byte) (*PaymentEvent, error)
}
