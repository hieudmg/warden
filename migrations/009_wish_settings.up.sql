CREATE TABLE wish_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    caller_keys TEXT NOT NULL,
    host_key BLOB
);

INSERT INTO wish_settings (id, enabled, port, caller_keys) VALUES (1, 0, 2222, '[]');
