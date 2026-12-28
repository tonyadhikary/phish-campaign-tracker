CREATE TABLE sites (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    domain text NOT NULL UNIQUE,
    registered text NOT NULL,
    brand text NOT NULL,
    score smallint NOT NULL CHECK (score BETWEEN 0 AND 100),
    reasons jsonb NOT NULL,
    cert_names text[] NOT NULL CHECK (cardinality(cert_names) <= 100),
    logged_at timestamptz NOT NULL,
    detected_at timestamptz NOT NULL DEFAULT now(),
    source_log text NOT NULL
);
CREATE INDEX sites_newest ON sites (detected_at DESC, id DESC);

CREATE TABLE positions (
    log_name text PRIMARY KEY,
    family text NOT NULL,
    next_index bigint NOT NULL,
    tree_size bigint NOT NULL,
    last_entry_at timestamptz,
    closed boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE gaps (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    log_name text NOT NULL,
    from_index bigint NOT NULL,
    to_index bigint NOT NULL,
    reason text NOT NULL CHECK (reason IN ('too_old', 'corrupt_tile', 'log_closed')),
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (to_index > from_index)
);

CREATE TABLE daily_counts (
    day date NOT NULL,
    log_name text NOT NULL,
    entries bigint NOT NULL,
    names bigint NOT NULL,
    rejected bigint NOT NULL,
    kept bigint NOT NULL,
    PRIMARY KEY (day, log_name)
);

CREATE TABLE collector_state (
    only_row boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    state text NOT NULL
        CHECK (state IN ('running', 'catching_up', 'paused_storage', 'stopped')),
    message text NOT NULL DEFAULT '',
    updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO collector_state (state) VALUES ('stopped');
