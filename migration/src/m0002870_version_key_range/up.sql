-- The C collation preserves the bytewise ordering of the encoded version keys.
-- PostgreSQL provides the version_key_range constructors when it creates the type.
CREATE TYPE public.version_key_range AS RANGE (
    SUBTYPE = text[],
    COLLATION = pg_catalog."C"
);
