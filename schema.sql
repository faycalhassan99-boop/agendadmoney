-- Migration D1 (le Worker crée aussi ces tables tout seul au premier appel, sans rien effacer)
CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, name TEXT NOT NULL, name_key TEXT NOT NULL UNIQUE, phone TEXT, salt TEXT NOT NULL, pin_hash TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, endpoint TEXT NOT NULL UNIQUE, p256dh TEXT NOT NULL, auth TEXT NOT NULL, ua TEXT, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS appointments (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, type TEXT NOT NULL, nom TEXT, soc TEXT, sujet TEXT, com TEXT, extra TEXT, start_ts INTEGER NOT NULL, avant INTEGER NOT NULL DEFAULT 0, cancelled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS participants (appt_id TEXT NOT NULL, user_id TEXT NOT NULL, PRIMARY KEY (appt_id, user_id));
CREATE TABLE IF NOT EXISTS reminders (id INTEGER PRIMARY KEY AUTOINCREMENT, appt_id TEXT NOT NULL, user_id TEXT NOT NULL, minutes_before INTEGER NOT NULL, fire_ts INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending', sent_at INTEGER, UNIQUE (appt_id, user_id, minutes_before));
CREATE INDEX IF NOT EXISTS idx_rem_due ON reminders (status, fire_ts);
CREATE TABLE IF NOT EXISTS reset_tokens (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS attempts (k TEXT PRIMARY KEY, n INTEGER NOT NULL, t INTEGER NOT NULL);
