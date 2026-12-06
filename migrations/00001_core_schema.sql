-- +goose Up
-- PaySplit core schema. All monetary values are integer kobo (NGN minor unit).

CREATE TABLE users (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    email             text NOT NULL,
    password_hash     text NOT NULL,
    first_name        text NOT NULL DEFAULT '',
    last_name         text NOT NULL DEFAULT '',
    phone             text,
    role              text NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    status            text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'deleted')),
    email_verified_at timestamptz,
    kyc_status        text NOT NULL DEFAULT 'not_started'
                      CHECK (kyc_status IN ('not_started', 'pending', 'verified', 'rejected')),
    kyc_tier          integer NOT NULL DEFAULT 0 CHECK (kyc_tier BETWEEN 0 AND 3),
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_email_lower_uidx ON users (lower(email));

CREATE TABLE auth_refresh_tokens (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    family_id    uuid NOT NULL,
    token_hash   text NOT NULL UNIQUE,
    expires_at   timestamptz NOT NULL,
    revoked_at   timestamptz,
    replaced_by  uuid,
    user_agent   text,
    ip           inet,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX auth_refresh_tokens_user_idx ON auth_refresh_tokens (user_id);
CREATE INDEX auth_refresh_tokens_family_idx ON auth_refresh_tokens (family_id);

CREATE TABLE auth_one_time_tokens (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    purpose    text NOT NULL CHECK (purpose IN ('email_verification', 'password_reset')),
    token_hash text NOT NULL UNIQUE,
    expires_at timestamptz NOT NULL,
    used_at    timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX auth_one_time_tokens_user_purpose_idx ON auth_one_time_tokens (user_id, purpose);

CREATE TABLE kyc_verifications (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id            uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    provider           text NOT NULL DEFAULT 'dojah',
    id_type            text NOT NULL CHECK (id_type IN ('nin', 'bvn', 'liveness')),
    identifier_masked  text NOT NULL,
    status             text NOT NULL DEFAULT 'pending'
                       CHECK (status IN ('pending', 'verified', 'rejected', 'failed')),
    provider_reference text,
    tier_awarded       integer CHECK (tier_awarded BETWEEN 0 AND 3),
    failure_reason     text,
    metadata           jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX kyc_verifications_user_idx ON kyc_verifications (user_id, created_at DESC);
CREATE UNIQUE INDEX kyc_verifications_provider_ref_uidx
    ON kyc_verifications (provider, provider_reference)
    WHERE provider_reference IS NOT NULL;

CREATE TABLE virtual_accounts (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id              uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    provider             text NOT NULL DEFAULT 'paystack',
    customer_code        text,
    account_number       text NOT NULL,
    account_name         text NOT NULL,
    bank_name            text NOT NULL,
    provider_reference   text,
    status               text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'inactive')),
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX virtual_accounts_user_active_uidx
    ON virtual_accounts (user_id) WHERE status = 'active';

CREATE TABLE wallets (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id           uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    type              text NOT NULL CHECK (type IN ('collection', 'savings')),
    currency          char(3) NOT NULL DEFAULT 'NGN',
    available_balance bigint NOT NULL DEFAULT 0 CHECK (available_balance >= 0),
    reserved_balance  bigint NOT NULL DEFAULT 0 CHECK (reserved_balance >= 0),
    version           bigint NOT NULL DEFAULT 0,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    UNIQUE (user_id, type)
);

CREATE TABLE ledger_accounts (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    code        text NOT NULL UNIQUE,
    name        text NOT NULL,
    type        text NOT NULL CHECK (type IN ('asset', 'liability', 'equity', 'revenue', 'expense')),
    normal_side text NOT NULL CHECK (normal_side IN ('debit', 'credit')),
    owner_id    uuid REFERENCES users (id) ON DELETE RESTRICT,
    wallet_id   uuid REFERENCES wallets (id) ON DELETE RESTRICT,
    balance     bigint NOT NULL DEFAULT 0,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX ledger_accounts_wallet_uidx ON ledger_accounts (wallet_id) WHERE wallet_id IS NOT NULL;

CREATE TABLE ledger_transactions (
    id                       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    reference                text NOT NULL UNIQUE,
    kind                     text NOT NULL,
    description              text NOT NULL,
    reverses_transaction_id  uuid UNIQUE REFERENCES ledger_transactions (id),
    created_at               timestamptz NOT NULL DEFAULT now(),
    posted_at                timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE ledger_entries (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    transaction_id uuid NOT NULL REFERENCES ledger_transactions (id),
    account_id     uuid NOT NULL REFERENCES ledger_accounts (id),
    direction      text NOT NULL CHECK (direction IN ('debit', 'credit')),
    amount_kobo    bigint NOT NULL CHECK (amount_kobo > 0),
    balance_before bigint NOT NULL,
    balance_after  bigint NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ledger_entries_account_idx ON ledger_entries (account_id, created_at);
CREATE INDEX ledger_entries_transaction_idx ON ledger_entries (transaction_id);

CREATE TABLE beneficiaries (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name           text NOT NULL,
    bank_code      text NOT NULL,
    bank_name      text NOT NULL,
    account_number text NOT NULL,
    account_name   text NOT NULL,
    recipient_code text,
    status         text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'pending', 'failed', 'archived')),
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    deleted_at     timestamptz
);
CREATE UNIQUE INDEX beneficiaries_active_uidx
    ON beneficiaries (user_id, bank_code, account_number) WHERE deleted_at IS NULL;

CREATE TABLE split_rules (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name           text NOT NULL,
    type           text NOT NULL CHECK (type IN ('fixed', 'percentage', 'savings')),
    amount_kobo    bigint CHECK (amount_kobo > 0),
    percentage_bps integer CHECK (percentage_bps BETWEEN 1 AND 10000),
    beneficiary_id uuid REFERENCES beneficiaries (id) ON DELETE RESTRICT,
    priority       integer NOT NULL DEFAULT 100,
    is_active      boolean NOT NULL DEFAULT true,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    CHECK (
        (type = 'fixed' AND amount_kobo IS NOT NULL AND percentage_bps IS NULL)
        OR (type = 'percentage' AND percentage_bps IS NOT NULL AND amount_kobo IS NULL)
        OR (type = 'savings' AND ((amount_kobo IS NOT NULL) <> (percentage_bps IS NOT NULL)))
    ),
    CHECK (
        (type IN ('fixed', 'percentage') AND beneficiary_id IS NOT NULL)
        OR (type = 'savings' AND beneficiary_id IS NULL)
    )
);
CREATE INDEX split_rules_user_priority_idx ON split_rules (user_id, priority, created_at) WHERE is_active;

CREATE TABLE salary_deposits (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id            uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    amount_kobo        bigint NOT NULL CHECK (amount_kobo > 0),
    provider           text NOT NULL DEFAULT 'paystack',
    provider_reference text NOT NULL,
    status             text NOT NULL DEFAULT 'received'
                       CHECK (status IN ('received', 'processing', 'processed', 'failed')),
    paid_at            timestamptz,
    raw_event          jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    UNIQUE (provider, provider_reference)
);

CREATE TABLE split_executions (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id              uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    salary_deposit_id    uuid UNIQUE REFERENCES salary_deposits (id) ON DELETE RESTRICT,
    reference            text NOT NULL UNIQUE,
    source               text NOT NULL CHECK (source IN ('webhook', 'manual', 'scheduled')),
    incoming_amount_kobo bigint NOT NULL CHECK (incoming_amount_kobo > 0),
    total_allocated_kobo bigint NOT NULL DEFAULT 0 CHECK (total_allocated_kobo >= 0),
    remainder_kobo       bigint NOT NULL DEFAULT 0 CHECK (remainder_kobo >= 0),
    status               text NOT NULL DEFAULT 'pending'
                         CHECK (status IN ('pending', 'processing', 'completed', 'partially_failed', 'failed')),
    error                text,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now(),
    completed_at         timestamptz,
    CHECK (total_allocated_kobo + remainder_kobo = incoming_amount_kobo)
);
CREATE INDEX split_executions_user_idx ON split_executions (user_id, created_at DESC);

CREATE TABLE split_allocations (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    execution_id          uuid NOT NULL REFERENCES split_executions (id) ON DELETE CASCADE,
    rule_id               uuid REFERENCES split_rules (id) ON DELETE SET NULL,
    beneficiary_id        uuid REFERENCES beneficiaries (id) ON DELETE SET NULL,
    destination_wallet_id uuid REFERENCES wallets (id) ON DELETE SET NULL,
    kind                  text NOT NULL CHECK (kind IN ('payout', 'savings')),
    amount_kobo           bigint NOT NULL CHECK (amount_kobo > 0),
    status                text NOT NULL DEFAULT 'pending'
                          CHECK (status IN ('pending', 'processing', 'succeeded', 'failed')),
    error                 text,
    created_at            timestamptz NOT NULL DEFAULT now(),
    updated_at            timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX split_allocations_execution_idx ON split_allocations (execution_id);

CREATE TABLE payouts (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id            uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    execution_id       uuid NOT NULL REFERENCES split_executions (id) ON DELETE RESTRICT,
    allocation_id      uuid NOT NULL UNIQUE REFERENCES split_allocations (id) ON DELETE RESTRICT,
    beneficiary_id     uuid NOT NULL REFERENCES beneficiaries (id) ON DELETE RESTRICT,
    amount_kobo        bigint NOT NULL CHECK (amount_kobo > 0),
    reference          text NOT NULL UNIQUE,
    provider           text NOT NULL DEFAULT 'paystack',
    recipient_code     text NOT NULL,
    status             text NOT NULL DEFAULT 'pending'
                       CHECK (status IN ('pending', 'processing', 'success', 'failed', 'reversed')),
    transfer_code      text,
    provider_reference text,
    attempts           integer NOT NULL DEFAULT 0,
    last_error         text,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    processed_at       timestamptz
);
CREATE INDEX payouts_user_idx ON payouts (user_id, created_at DESC);
CREATE INDEX payouts_status_idx ON payouts (status) WHERE status IN ('pending', 'processing');

CREATE TABLE salary_schedules (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    frequency    text NOT NULL CHECK (frequency IN ('monthly', 'weekly', 'biweekly')),
    day_of_month integer CHECK (day_of_month BETWEEN 1 AND 28),
    amount_kobo  bigint CHECK (amount_kobo > 0),
    next_run_at  timestamptz NOT NULL,
    last_run_at  timestamptz,
    is_active    boolean NOT NULL DEFAULT true,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    CHECK (frequency <> 'monthly' OR day_of_month IS NOT NULL)
);
CREATE INDEX salary_schedules_due_idx ON salary_schedules (next_run_at) WHERE is_active;

CREATE TABLE jobs (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    type         text NOT NULL,
    payload      jsonb NOT NULL DEFAULT '{}'::jsonb,
    status       text NOT NULL DEFAULT 'queued'
                 CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'dead')),
    attempts     integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL DEFAULT 5,
    run_at       timestamptz NOT NULL DEFAULT now(),
    locked_at    timestamptz,
    locked_by    text,
    last_error   text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX jobs_due_idx ON jobs (run_at) WHERE status = 'queued';
CREATE INDEX jobs_status_idx ON jobs (status);

CREATE TABLE webhook_events (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    provider     text NOT NULL,
    event_id     text NOT NULL,
    event_type   text NOT NULL,
    payload_sha256 text NOT NULL,
    status       text NOT NULL DEFAULT 'processing'
                 CHECK (status IN ('processing', 'processed', 'failed')),
    error        text,
    received_at  timestamptz NOT NULL DEFAULT now(),
    processed_at timestamptz,
    UNIQUE (provider, event_id)
);

CREATE TABLE notifications (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id            uuid REFERENCES users (id) ON DELETE CASCADE,
    channel            text NOT NULL DEFAULT 'email' CHECK (channel IN ('email', 'in_app')),
    type               text NOT NULL,
    recipient          text NOT NULL,
    subject            text NOT NULL,
    body               text NOT NULL,
    status             text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed')),
    provider_reference text,
    error              text,
    attempts           integer NOT NULL DEFAULT 0,
    sent_at            timestamptz,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX notifications_pending_idx ON notifications (status) WHERE status = 'pending';

CREATE TABLE audit_logs (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_id   uuid,
    actor_type text NOT NULL DEFAULT 'user',
    action     text NOT NULL,
    entity     text NOT NULL,
    entity_id  text,
    metadata   jsonb NOT NULL DEFAULT '{}'::jsonb,
    ip         inet,
    user_agent text,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_logs_entity_idx ON audit_logs (entity, entity_id);
CREATE INDEX audit_logs_actor_idx ON audit_logs (actor_id, created_at DESC);

CREATE TABLE idempotency_keys (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id       uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    key           text NOT NULL,
    method        text NOT NULL,
    path          text NOT NULL,
    request_hash  text NOT NULL,
    status        text NOT NULL DEFAULT 'in_progress' CHECK (status IN ('in_progress', 'completed')),
    response_code integer,
    response_body jsonb,
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL DEFAULT now() + interval '24 hours',
    UNIQUE (user_id, key)
);

-- +goose Down
DROP TABLE IF EXISTS idempotency_keys;
DROP TABLE IF EXISTS audit_logs;
DROP TABLE IF EXISTS notifications;
DROP TABLE IF EXISTS webhook_events;
DROP TABLE IF EXISTS jobs;
DROP TABLE IF EXISTS salary_schedules;
DROP TABLE IF EXISTS payouts;
DROP TABLE IF EXISTS split_allocations;
DROP TABLE IF EXISTS split_executions;
DROP TABLE IF EXISTS salary_deposits;
DROP TABLE IF EXISTS split_rules;
DROP TABLE IF EXISTS beneficiaries;
DROP TABLE IF EXISTS ledger_entries;
DROP TABLE IF EXISTS ledger_transactions;
DROP TABLE IF EXISTS ledger_accounts;
DROP TABLE IF EXISTS wallets;
DROP TABLE IF EXISTS virtual_accounts;
DROP TABLE IF EXISTS kyc_verifications;
DROP TABLE IF EXISTS auth_one_time_tokens;
DROP TABLE IF EXISTS auth_refresh_tokens;
DROP TABLE IF EXISTS users;
