SELECT id, occurred_at, kind, data FROM events WHERE id > ?1 ORDER BY id;
