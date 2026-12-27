# Payment Reconciliation Engine

A fault-tolerant, auditable **Payment Reconciliation Engine** designed in **Go** and **PostgreSQL** to guarantee financial accuracy across asynchronous payment gateways (PSPs), internal ledgers, and external settlement statements.

> **Project Status:** Repository structure and placeholder modules are scaffolded and ready for implementation. All architectural flows, schemas, and interfaces documented below describe the target design mapped directly to this layout.

---

## Table of Contents

- [Why This Exists](#why-this-exists)
- [Core Financial & Reliability Guarantees](#core-financial--reliability-guarantees)
- [System Architecture](#system-architecture)
- [Repository Structure](#repository-structure)
- [Module Breakdown](#module-breakdown)
- [Database Schema & Migrations](#database-schema--migrations)
- [Payment Lifecycle & State Machine](#payment-lifecycle--state-machine)
- [Double-Entry Ledger Model](#double-entry-ledger-model)
- [Reconciliation & Discrepancy Engine](#reconciliation--discrepancy-engine)
- [Failure Recovery & Resilience](#failure-recovery--resilience)
- [API & Webhook Endpoints](#api--webhook-endpoints)
- [Testing Strategy](#testing-strategy)
- [Configuration & Local Setup](#configuration--local-setup)
- [Observability & Deployment](#observability--deployment)

---

## Why This Exists

Distributed payment systems fail in subtle, costly ways:
- Webhooks arrive **duplicated**, **out of order**, or **never at all** during provider outages.
- Network timeouts leave payments stuck in intermediate states (`authorized` vs `captured`).
- Concurrent retries risk **double captures**, **over-refunds**, or **duplicate ledger entries**.
- External PSP settlement reports can diverge from internal records due to fees, FX rounding, chargebacks, or silent gateway failures.

This engine treats every state transition and financial posting as **idempotent, transactional, double-entry verified, and continuously reconciled** against external settlement data.

---

## Core Financial & Reliability Guarantees

| Guarantee | Mechanism |
| :--- | :--- |
| **Zero Floating-Point Drift** | All monetary values are stored and computed in integer minor units (`int64`, e.g., cents/paise) paired with ISO-4217 currency codes. |
| **Exactly-Once Side Effects** | Idempotency keys with canonical SHA-256 request hashing (`409 Conflict` on payload mismatch) and lease-based in-flight locks. |
| **Atomic State & Event Persistence** | Transactional Outbox pattern ensures state changes and domain events commit in the same database transaction. |
| **Balanced Double-Entry Ledger** | Every financial movement enforces `SUM(debits) == SUM(credits)` per currency on append-only journal tables. |
| **Optimistic Concurrency Control** | Versioned payment rows prevent lost updates during simultaneous webhook, API, and reconciliation writes. |
| **Automated Self-Healing** | Stale-lock sweepers rescue crashed worker jobs; Dead-Letter Queue (DLQ) enables safe replay; reconciliation auto-resolves eligible missed webhooks. |
| **Tamper-Evident Audit Trail** | Append-only audit logs linked via SHA-256 hash chaining (`prev_hash` -> `record_hash`). |

---

## System Architecture

```mermaid
flowchart LR
    PSP["Payment Service Provider (Webhooks & Settlements)"]
    API["HTTP API & Webhook Ingestion (internal/webhook)"]
    IDEM["Idempotency Guard (internal/idempotency)"]
    OUTBOX["Transactional Outbox (internal/events)"]
    PROC["Async Worker Pool (internal/processor)"]
    PAY["Payments State Machine (internal/payments)"]
    LEDGER["Double-Entry Ledger (internal/ledger)"]
    RECON["Reconciliation Engine (internal/reconciliation)"]
    REC["Recovery & DLQ (internal/recovery)"]
    AUDIT["Hash-Chained Audit Log (internal/audit)"]
    DB[("PostgreSQL")]

    PSP -->|"Signed Webhook"| API
    API --> IDEM
    API --> OUTBOX
    OUTBOX --> PROC
    PROC --> IDEM
    PROC --> PAY
    PROC --> LEDGER
    PROC --> AUDIT
    PROC -->|"Exhausted Retries"| REC
    REC -->|"Replay"| OUTBOX
    PSP -->|"Settlement Statement (CSV/JSON)"| RECON
    RECON -->|"Compare & Auto-Resolve"| PAY
    RECON --> LEDGER
    RECON --> AUDIT
    PAY --> DB
    LEDGER --> DB
    OUTBOX --> DB
    IDEM --> DB
    RECON --> DB
    AUDIT --> DB
```

### Event Processing Flow

```mermaid
sequenceDiagram
    participant PSP as External PSP
    participant WH as Webhook Handler
    participant Idem as Idempotency Store
    participant Outbox as Outbox Queue
    participant Worker as Event Processor
    participant Pay as Payments Service
    participant Ledger as Double-Entry Ledger
    participant Audit as Audit Trail

    PSP->>WH: POST /webhooks/{provider} (HMAC + Timestamp)
    WH->>WH: Verify HMAC-SHA256 & Replay Window
    WH->>Idem: Acquire(scope, idempotency_key, payload_hash)
    alt Duplicate Replay
        Idem-->>WH: Completed (Cached Response)
        WH-->>PSP: 200 OK
    else New Event
        WH->>Outbox: Enqueue Event + Mark Idempotency Accepted
        WH-->>PSP: 202 Accepted
    end

    Worker->>Outbox: ClaimBatch (FOR UPDATE SKIP LOCKED)
    Worker->>Pay: Apply State Transition (Optimistic Lock)
    Worker->>Ledger: Post Balanced Journal Entry
    Worker->>Audit: Append Hash-Chained Audit Record
    Worker->>Outbox: MarkProcessed
```

---

## Repository Structure

```text
payment-reconciliation-engine/
├── cmd/
│   └── server/
│       └── main.go                                     # Application bootstrap, DI wiring, HTTP server & worker lifecycle
├── internal/
│   ├── webhook/
│   │   ├── handler.go                                  # HTTP ingestion, payload limits, idempotency integration
│   │   └── signature.go                                # Constant-time HMAC-SHA256 verification & timestamp tolerance
│   ├── payments/
│   │   ├── payment.go                                  # Domain entities, minor-unit Money type, finite state machine
│   │   ├── service.go                                  # Payment lifecycle commands (authorize, capture, refund, void)
│   │   └── repository.go                               # Persistence interface & Postgres/Memory implementations
│   ├── events/
│   │   ├── event.go                                    # Canonical event envelopes and domain event types
│   │   └── outbox.go                                   # Transactional outbox claiming, retries, and scheduling
│   ├── processor/
│   │   ├── processor.go                                # Event routing, transaction coordination, error classification
│   │   └── worker.go                                   # Concurrent worker pool, graceful drain, panic recovery
│   ├── idempotency/
│   │   ├── idempotency.go                              # Key acquisition, payload hash conflict detection, lease TTLs
│   │   └── store.go                                    # Idempotency persistence & expired-key cleanup
│   ├── ledger/
│   │   ├── ledger.go                                   # Chart of accounts, trial balance verification, posting workflows
│   │   ├── entry.go                                    # Journal entry & debit/credit posting invariants
│   │   └── repository.go                               # Append-only ledger storage
│   ├── reconciliation/
│   │   ├── reconciler.go                               # Multi-way matching (internal payments vs ledger vs PSP)
│   │   ├── discrepancy.go                              # Discrepancy taxonomy, severity rules, auto/manual resolution
│   │   └── settlement.go                               # PSP settlement statement parsers (CSV/JSON) & normalization
│   ├── recovery/
│   │   ├── recovery.go                                 # Stale-lock sweeper, stuck-payment watchdog, circuit breaker
│   │   └── dlq.go                                      # Dead-letter quarantine, inspection, and safe replay
│   └── audit/
│       ├── audit.go                                    # Immutable audit recording & SHA-256 hash-chain verification
│       └── repository.go                               # Append-only audit log storage
├── migrations/
│   ├── 000001_init_payments.up.sql                     # Core payments table & indexes
│   ├── 000001_init_payments.down.sql                   # Rollback for payments schema
│   ├── 000002_init_events_idempotency.up.sql           # Outbox events & idempotency keys tables
│   ├── 000002_init_events_idempotency.down.sql         # Rollback for events & idempotency schema
│   ├── 000003_init_ledger.up.sql                       # Ledger accounts, entries, and postings tables
│   ├── 000003_init_ledger.down.sql                     # Rollback for ledger schema
│   ├── 000004_init_reconciliation_audit.up.sql         # Settlements, runs, discrepancies, DLQ, and audit logs
│   └── 000004_init_reconciliation_audit.down.sql       # Rollback for reconciliation & audit schema
├── tests/
│   ├── integration/
│   │   └── integration_test.go                         # End-to-end flows across ingestion, ledger, and reconciliation
│   ├── concurrency/
│   │   └── concurrency_test.go                         # Race-detector stress tests for locks, workers, and idempotency
│   └── failure/
│       └── failure_test.go                             # Chaos tests: worker crashes, out-of-order events, DLQ, tampering
├── deployments/
│   ├── Dockerfile                                      # Multi-stage container image definition
│   └── prometheus.yml                                  # Metrics scrape configuration
├── docs/
│   ├── architecture.md                                 # Deep-dive system architecture & design trade-offs
│   ├── api.md                                          # REST API & Webhook contract documentation
│   └── state-machine.md                                # Payment state transitions & convergence rules
├── docker-compose.yml                                  # Local orchestration (App, PostgreSQL, Prometheus)
└── README.md
```

---

## Module Breakdown

### `cmd/server`
Bootstraps configuration, database connection pooling, migration execution, HTTP server routes, background workers (`processor`, `reconciliation`, `recovery`), and graceful shutdown on `SIGINT`/`SIGTERM`.

### `internal/webhook`
Handles external PSP webhook delivery:
- Enforces body size caps and content validation.
- Performs constant-time HMAC-SHA256 verification (`crypto/hmac`) with anti-replay timestamp checks.
- Integrates directly with `internal/idempotency` and `internal/events` so valid events are accepted reliably (`202 Accepted`) and duplicate deliveries replay cleanly (`200 OK`).

### `internal/payments`
Owns the core payment domain model and strict finite state machine:
- Supports `Create`, `Authorize`, `Capture` (full & partial), `Refund` (full & partial), `Void`, `MarkFailed`, `MarkDisputed`, and `MarkSettled`.
- Guards against over-capture, over-refund, currency mismatches, and concurrent writes via optimistic locking (`version`).

### `internal/idempotency`
Prevents duplicate processing across HTTP commands, webhooks, and async workers:
- Computes deterministic SHA-256 hashes of request payloads to detect conflicting reuse of an existing key (`409 Conflict`).
- Uses lease expiration (`locked_until`) so crashed workers do not permanently wedge in-flight keys.

### `internal/events`
Implements the transactional outbox pattern:
- Stores canonical domain events with attempt counters, backoff timestamps (`next_attempt_at`), and worker lease tracking (`FOR UPDATE SKIP LOCKED` in PostgreSQL).

### `internal/processor`
Runs the asynchronous worker pool:
- Polls batches of pending outbox events concurrently.
- Coordinates idempotency acquisition, payment state transitions, double-entry ledger postings, and audit trail writes.
- Applies exponential backoff with jitter on transient errors and escalates exhausted events to `internal/recovery`.

### `internal/ledger`
Implements strict double-entry accounting:
- Maintains typed accounts (`asset`, `liability`, `revenue`, `expense`, `clearing`) per currency.
- Rejects any journal entry where `SUM(debits) != SUM(credits)` or posting amounts are non-positive.
- Supports idempotent journal posting and global trial-balance verification.

### `internal/reconciliation`
Continuously verifies consistency across three sources of truth:
1. Internal `payments` state
2. Internal `ledger` clearing balances
3. External PSP settlement statements (`CSV` / `JSON`)

Classifies mismatches and optionally auto-resolves deterministic cases (such as a missed `capture` webhook confirmed by an exact-amount settled PSP record) while flagging high-risk discrepancies for manual investigation.

### `internal/recovery`
Protects against partial failures and prolonged outages:
- **Stale-Lock Sweeper:** Reclaims events stuck in `processing` past their worker lease.
- **Dead-Letter Queue (DLQ):** Quarantines poisoned or repeatedly failing events with full context for inspection and safe replay.
- **Stuck-Payment Watchdog:** Surfaces payments lingering in transient states past SLA thresholds.
- **Circuit Breaker:** Protects downstream PSP recovery calls during provider degradation.

### `internal/audit`
Records an immutable history of every payment transition, ledger adjustment, discrepancy resolution, and DLQ replay:
- Computes `record_hash = SHA256(seq | actor | action | resource | before | after | timestamp | prev_hash)` so tampering, deletion, or reordering is detectable via chain verification.

---

## Database Schema & Migrations

Migrations live in `migrations/` using sequential `.up.sql` / `.down.sql` pairs compatible with `golang-migrate`:

1. **`000001_init_payments`** — `payments` table with `(provider, external_ref)` uniqueness, minor-unit columns (`amount_minor`, `captured_minor`, `refunded_minor`), `currency`, `status`, and `version`.
2. **`000002_init_events_idempotency`** — `idempotency_keys` (leases, hashes, cached responses) and `outbox_events` (status, attempts, backoff, worker locks).
3. **`000003_init_ledger`** — `ledger_accounts`, `ledger_entries` (unique `idempotency_key`), and append-only `ledger_postings`.
4. **`000004_init_reconciliation_audit`** — `provider_settlements`, `reconciliation_runs`, `reconciliation_discrepancies`, `dead_letter_events`, and hash-chained `audit_logs`.

---

## Payment Lifecycle & State Machine

```mermaid
stateDiagram-v2
    [*] --> initiated
    initiated --> authorized: Authorize
    initiated --> captured: Direct Capture
    initiated --> failed: Decline / Error
    initiated --> voided: Cancel

    authorized --> captured: Capture (Full / Partial)
    authorized --> voided: Void Authorization
    authorized --> failed: Auth Expired / Failed

    captured --> settled: PSP Settlement Confirmed
    captured --> partially_refunded: Partial Refund
    captured --> refunded: Full Refund
    captured --> disputed: Chargeback Opened

    settled --> partially_refunded: Partial Refund
    settled --> refunded: Full Refund
    settled --> disputed: Chargeback Opened

    partially_refunded --> refunded: Remaining Refund
    partially_refunded --> disputed: Chargeback Opened
```

> Detailed transition rules and out-of-order convergence behavior are documented in [docs/state-machine.md](docs/state-machine.md).

---

## Double-Entry Ledger Model

Every monetary state transition produces a balanced, immutable journal entry:

| Event | Debit Account | Credit Account | Effect |
| :--- | :--- | :--- | :--- |
| **Payment Captured** | `platform:psp_clearing:<ccy>` | `merchant:<id>:payable:<ccy>` | Recognizes funds owed by PSP and payable to merchant |
| **PSP Fee Deducted** | `merchant:<id>:payable:<ccy>` | `platform:fees_expense:<ccy>` | Records processing fee allocation |
| **Bank Settlement** | `platform:settlement_bank:<ccy>` | `platform:psp_clearing:<ccy>` | Clears PSP receivable upon bank payout |
| **Customer Refund** | `merchant:<id>:payable:<ccy>` | `platform:refunds_clearing:<ccy>` | Reverses merchant payable for refunded amount |
| **Chargeback / Dispute** | `platform:chargebacks:<ccy>` | `platform:psp_clearing:<ccy>` | Tracks disputed funds withheld by PSP |

Trial balance invariant across all posted entries for any currency `C`:

$$\sum \text{Debits}_{C} = \sum \text{Credits}_{C}$$

---

## Reconciliation & Discrepancy Engine

| Discrepancy Type | Description | Default Action |
| :--- | :--- | :--- |
| `missing_internal` | PSP settled a transaction absent from internal `payments` | Flag as `high` / `critical` for ops review |
| `missing_external` | Captured internal payment missing from PSP statement past settlement window | Escalate after T+N settlement grace period |
| `amount_mismatch` | Internal captured/net amount differs from external settlement record | Flag `high` (never auto-adjusted silently) |
| `currency_mismatch` | Currency recorded internally differs from PSP statement | Flag `critical` |
| `status_mismatch` | E.g. internal `authorized`/`failed` vs external `settled` | Safe auto-resolve when amount & currency match exactly (e.g. missed webhook); otherwise escalate |
| `duplicate_settlement` | Multiple settlement entries for the same `(provider, external_ref)` | Flag `critical` |
| `ledger_imbalance` | Payment state disagrees with posted ledger clearing balance | Flag `critical` and alert immediately |

---

## Failure Recovery & Resilience

- **Worker Crash During Processing:** Worker holds a time-bounded lease (`locked_until`). When the lease expires, `recovery` resets the event back to `pending` while idempotency prevents duplicate ledger entries.
- **Transient Downstream Failures:** Outbox retries with exponential backoff + jitter up to `max_attempts`.
- **Poison-Pill Payloads:** Events exceeding `max_attempts` move to the DLQ (`dead_letter_events`), keeping healthy traffic flowing until an operator resolves and replays them.
- **Tampered Data Detection:** Running audit chain verification recomputes every sequential SHA-256 link and pinpoints the exact corrupted sequence number if any row was altered.

---

## API & Webhook Endpoints

> Full request/response contracts are specified in [docs/api.md](docs/api.md).

### Ingestion & Payments
- `POST /webhooks/{provider}` — Ingest signed PSP webhooks (`X-Webhook-Signature`, `Idempotency-Key`)
- `POST /api/v1/payments` — Create/initiate a payment
- `GET /api/v1/payments/{id}` — Retrieve payment state and amounts
- `POST /api/v1/payments/{id}/capture` — Capture full or partial authorized amount
- `POST /api/v1/payments/{id}/refund` — Issue full or partial refund
- `POST /api/v1/payments/{id}/void` — Void an uncaptured authorization

### Ledger & Audit
- `GET /api/v1/ledger/accounts/{id}/balance` — Fetch account debit/credit balance
- `GET /api/v1/ledger/trial-balance` — Verify global debit/credit equilibrium
- `GET /api/v1/audit/logs` — Query immutable audit records
- `GET /api/v1/audit/verify` — Verify integrity of the SHA-256 audit hash chain

### Reconciliation & Recovery
- `POST /api/v1/reconciliation/runs` — Import PSP settlement statement and execute reconciliation
- `GET /api/v1/reconciliation/runs/{id}` — Fetch run summary and match counts
- `GET /api/v1/reconciliation/discrepancies` — List open or resolved discrepancies
- `POST /api/v1/reconciliation/discrepancies/{id}/resolve` — Manually resolve a discrepancy
- `GET /api/v1/recovery/dlq` — Inspect quarantined dead-letter events
- `POST /api/v1/recovery/dlq/{id}/replay` — Re-enqueue a DLQ event for processing

### Operations
- `GET /healthz` — Liveness probe
- `GET /readyz` — Readiness probe (DB connectivity)
- `GET /metrics` — Prometheus metrics exposition

---

## Testing Strategy

Tests are partitioned into three dedicated suites under `tests/`:

1. **Integration (`tests/integration/integration_test.go`)** — End-to-end flows: signed webhook ingestion -> outbox processing -> payment state transitions -> double-entry ledger balancing -> settlement import -> reconciliation & auto-resolution -> audit verification.
2. **Concurrency (`tests/concurrency/concurrency_test.go`)** — Designed for `go test -race`: parallel duplicate webhooks, concurrent partial captures/refunds competing on optimistic locks, multi-worker outbox contention, and concurrent ledger/audit writes.
3. **Failure & Chaos (`tests/failure/failure_test.go`)** — Mid-flight worker crash simulation & stale-lock recovery, poison-pill DLQ escalation & replay, out-of-order webhook convergence, circuit breaker state transitions, and tampered audit chain detection.

---

## Configuration & Local Setup

### Prerequisites
- **Go** 1.24+
- **PostgreSQL** 15+
- **Docker** & **Docker Compose** (for containerized local environment)

### Common Environment Variables

| Variable | Description | Example |
| :--- | :--- | :--- |
| `SERVER_ADDR` | HTTP listen address | `:8080` |
| `DATABASE_URL` | PostgreSQL connection string | `postgres://postgres:postgres@localhost:5432/reconciliation?sslmode=disable` |
| `WEBHOOK_SECRET` | HMAC-SHA256 verification secret | `whsec_local_dev_secret` |
| `WEBHOOK_TOLERANCE_SECONDS` | Max webhook timestamp age | `300` |
| `WORKER_CONCURRENCY` | Number of outbox processor goroutines | `8` |
| `EVENT_MAX_ATTEMPTS` | Retries before DLQ quarantine | `5` |
| `RECON_SETTLEMENT_GRACE_HOURS` | Grace window before flagging `missing_external` | `24` |

### Target Run Commands (Once Implemented)

```bash
# Start PostgreSQL, application server, and Prometheus
docker compose up --build

# Run unit, integration, concurrency, and failure suites with race detector
go test -race ./...

# Run server locally
go run ./cmd/server
```

---

## Observability & Deployment

- **`deployments/Dockerfile`** — Multi-stage build producing a minimal container runtime with bundled migrations.
- **`deployments/prometheus.yml`** — Scrapes `/metrics` for ingestion latency, outbox depth, DLQ counts, ledger trial-balance status, and reconciliation discrepancy gauges.
- **`docker-compose.yml`** — Orchestrates the API/worker service, PostgreSQL database, and metrics stack for local testing.
