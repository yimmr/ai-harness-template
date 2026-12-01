CREATE TABLE messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('user', 'assistant', 'system')),
    content TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT '2026-01-01T00:00:01Z'
);

CREATE INDEX idx_messages_session_id ON messages(session_id);

INSERT INTO messages (id, session_id, role, content)
VALUES (1, 1, 'user', 'hello schema-first persistence');
