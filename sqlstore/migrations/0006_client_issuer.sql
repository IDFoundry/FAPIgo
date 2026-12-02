-- Existing registrations belong to the legacy, unbound registry until an
-- operator assigns their verified issuer. Old binaries can still read them.
ALTER TABLE {clients} ADD COLUMN issuer {{key}} NOT NULL DEFAULT '';
