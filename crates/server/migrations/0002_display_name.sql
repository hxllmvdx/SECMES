ALTER TABLE users ADD COLUMN display_name text;
UPDATE users SET display_name = login;
ALTER TABLE users ALTER COLUMN display_name SET NOT NULL;
ALTER TABLE users ADD CONSTRAINT valid_display_name CHECK (char_length(display_name) BETWEEN 1 AND 48);
