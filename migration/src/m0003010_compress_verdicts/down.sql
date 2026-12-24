ALTER TABLE correlation_verdict_row ALTER COLUMN snapshot TYPE jsonb USING NULL::jsonb;
