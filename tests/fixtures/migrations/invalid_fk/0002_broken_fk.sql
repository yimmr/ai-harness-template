-- Simulate a migration that bypassed foreign_keys enforcement and left an orphan row.
PRAGMA foreign_keys = OFF;
INSERT INTO sessions (id, user_id, title) VALUES (10, 999, 'orphan-session');
PRAGMA foreign_keys = ON;
