ALTER TABLE correlation_verdict_row ALTER COLUMN snapshot TYPE bytea USING NULL::bytea;
