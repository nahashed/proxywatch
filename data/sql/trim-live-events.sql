DELETE FROM events WHERE id <= (SELECT MAX(id) FROM events) - ?1;
