CREATE TABLE IF NOT EXISTS lab_checks(
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,
 authorization_id TEXT NOT NULL REFERENCES authorizations(id),
 project TEXT NOT NULL, target TEXT NOT NULL, title TEXT NOT NULL,
 snapshot TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN
 ('needs_evidence','pending_review','reviewed','dismissed','returned')),
 review TEXT, reviewer TEXT, reviewed_ts INTEGER,
 previous_id INTEGER REFERENCES lab_checks(id)
);
CREATE INDEX IF NOT EXISTS lab_checks_state ON lab_checks(state,id);
PRAGMA user_version=13;
