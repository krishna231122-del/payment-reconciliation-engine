package events

type PaymentEvent struct {
	Provider        string
	ProviderEventID string
	PaymentID       string
	EventType       string
	Status          string
	Amount          int64
	Currency        string
}
