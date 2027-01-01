CREATE TABLE auth_attempts (
    bucket text PRIMARY KEY,
    attempts integer NOT NULL,
    window_start timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX auth_attempts_window_idx ON auth_attempts(window_start);
