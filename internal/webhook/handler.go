package webhook

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

const DefaultMaxBodyBytes int64 = 1 << 20

var (
	ErrDuplicateWebhook    = errors.New("webhook: duplicate webhook")
	ErrIdempotencyConflict = errors.New("webhook: idempotency conflict")
	ErrInvalidPayload      = errors.New("webhook: invalid payload")
)

type Service interface {
	ProcessWebhook(ctx context.Context, provider string, body []byte) error
}

type Handler struct {
	verifiers    ProviderRegistry
	service      Service
	maxBodyBytes int64
}

func NewHandler(verifiers ProviderRegistry, service Service) *Handler {
	return &Handler{
		verifiers:    verifiers,
		service:      service,
		maxBodyBytes: DefaultMaxBodyBytes,
	}
}

func (h *Handler) HandleWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if h.service == nil {
		http.Error(w, "webhook service unavailable", http.StatusInternalServerError)
		return
	}

	provider := extractProvider(r)
	if provider == "" {
		http.Error(w, "missing webhook provider", http.StatusBadRequest)
		return
	}

	body, ok := h.readBody(w, r)
	if !ok {
		return
	}

	if err := h.verifiers.VerifyRequest(provider, r, body); err != nil {
		writeVerifyError(w, err)
		return
	}

	if !json.Valid(body) {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}

	err := h.service.ProcessWebhook(r.Context(), provider, body)
	switch {
	case err == nil:
		w.WriteHeader(http.StatusAccepted)
	case errors.Is(err, ErrDuplicateWebhook):
		w.WriteHeader(http.StatusOK)
	case errors.Is(err, ErrIdempotencyConflict):
		http.Error(w, "idempotency conflict", http.StatusConflict)
	case errors.Is(err, ErrInvalidPayload):
		http.Error(w, "invalid payload", http.StatusBadRequest)
	default:
		http.Error(w, "webhook processing failed", http.StatusInternalServerError)
	}
}

func (h *Handler) readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if r.Body == nil {
		http.Error(w, "empty request body", http.StatusBadRequest)
		return nil, false
	}
	defer r.Body.Close()

	limit := h.maxBodyBytes
	if limit <= 0 {
		limit = DefaultMaxBodyBytes
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return nil, false
		}
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return nil, false
	}

	if len(body) == 0 {
		http.Error(w, "empty request body", http.StatusBadRequest)
		return nil, false
	}

	return body, true
}

func writeVerifyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrUnsupportedProvider):
		http.Error(w, "unsupported webhook provider", http.StatusNotFound)
	case errors.Is(err, ErrInvalidSignature):
		http.Error(w, "invalid signature format", http.StatusBadRequest)
	default:
		http.Error(w, "unauthorized webhook signature", http.StatusUnauthorized)
	}
}

func extractProvider(r *http.Request) string {
	if p := strings.TrimSpace(r.PathValue("provider")); p != "" {
		return p
	}
	trimmed := strings.Trim(r.URL.Path, "/")
	if rest, ok := strings.CutPrefix(trimmed, "webhooks/"); ok && !strings.Contains(rest, "/") {
		return strings.TrimSpace(rest)
	}
	return ""
}
