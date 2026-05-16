CREATE TABLE IF NOT EXISTS teachers (
    id SERIAL PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(100) UNIQUE NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'teacher'
);

CREATE TABLE IF NOT EXISTS teacher_accounts (
    id SERIAL PRIMARY KEY,
    teacher_id INTEGER REFERENCES teachers(id) ON DELETE CASCADE,
    password_hash VARCHAR(255) NOT NULL
);

CREATE TABLE IF NOT EXISTS password_resets (
    id SERIAL PRIMARY KEY,
    teacher_id INTEGER REFERENCES teachers(id) ON DELETE CASCADE,
    token VARCHAR(64) UNIQUE NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    used BOOLEAN DEFAULT FALSE
);

-- ── Invitationer ─────────────────────────
CREATE TABLE IF NOT EXISTS teacher_invitations (
    id SERIAL PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(100) NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'teacher',
    token VARCHAR(64) UNIQUE NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    used BOOLEAN DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS classes (
    id SERIAL PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    teacher_id INTEGER REFERENCES teachers(id)
);

CREATE TABLE IF NOT EXISTS students (
    id SERIAL PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    rfid_uid VARCHAR(50) UNIQUE
);

CREATE TABLE IF NOT EXISTS attendance (
    id SERIAL PRIMARY KEY,
    student_id INTEGER REFERENCES students(id),
    class_id INTEGER REFERENCES classes(id),
    date DATE NOT NULL DEFAULT CURRENT_DATE,
    status VARCHAR(20) NOT NULL DEFAULT 'fraværende',
    scanned_at TIME,
    unit_id VARCHAR(50),
    UNIQUE (student_id, class_id, date)
);

-- ── Logunit logs ─────────────────────────
CREATE TABLE IF NOT EXISTS device_logs (
    id      SERIAL PRIMARY KEY,
    ts      TIMESTAMP NOT NULL DEFAULT NOW(),
    unit_id VARCHAR(50),
    level   VARCHAR(10) NOT NULL,   -- INFO / WARN / ERROR
    event   VARCHAR(50) NOT NULL,   -- fx SCAN_OK, SCAN_FAIL, BOOT
    details JSONB                   -- valgfrie ekstrafelter
);

-- Migrer eksisterende databaser
ALTER TABLE attendance ADD COLUMN IF NOT EXISTS unit_id VARCHAR(50);

-- ── Seed-data (anonym testdata) ───────────
-- Standardadgangskode for alle testbrugere: "test1234"
INSERT INTO teachers (name, email, role) VALUES
    ('Lærer 1',      'laerer1@skole.dk',      'teacher'),
    ('Lærer 2',      'laerer2@skole.dk',      'teacher'),
    ('Lærer 3',      'laerer3@skole.dk',      'teacher'),
    ('Lærer 4',      'laerer4@skole.dk',      'teacher'),
    ('Studieadmin',  'studieadmin@skole.dk',  'studieadmin'),
    ('Admin 1',      'admin1@skole.dk',       'admin'),
    ('Admin 2',      'admin2@skole.dk',       'admin')
ON CONFLICT DO NOTHING;

-- Adgangskode: "test1234" (bcrypt cost=12)
INSERT INTO teacher_accounts (teacher_id, password_hash) VALUES
    (1, '$2b$12$5/4txnLh52LGEweTE3g1rerqysuV2GCm6S0g9QSkNPSugXLW0B7/S'),
    (2, '$2b$12$5/4txnLh52LGEweTE3g1rerqysuV2GCm6S0g9QSkNPSugXLW0B7/S'),
    (3, '$2b$12$5/4txnLh52LGEweTE3g1rerqysuV2GCm6S0g9QSkNPSugXLW0B7/S'),
    (4, '$2b$12$5/4txnLh52LGEweTE3g1rerqysuV2GCm6S0g9QSkNPSugXLW0B7/S'),
    (5, '$2b$12$5/4txnLh52LGEweTE3g1rerqysuV2GCm6S0g9QSkNPSugXLW0B7/S'),
    (6, '$2b$12$5/4txnLh52LGEweTE3g1rerqysuV2GCm6S0g9QSkNPSugXLW0B7/S'),
    (7, '$2b$12$5/4txnLh52LGEweTE3g1rerqysuV2GCm6S0g9QSkNPSugXLW0B7/S')
ON CONFLICT DO NOTHING;

INSERT INTO classes (name, teacher_id) VALUES
    ('Netværksteknologi',                       1),
    ('Indlejrede systemer',                     2),
    ('Programmering',                           3),
    ('Projektstyring og forretningsforståelse', 4),
    ('Databaser og systemudvikling',            6),
    ('Netværk og Infrastruktur',                7)
ON CONFLICT DO NOTHING;

INSERT INTO students (name) VALUES
    ('Elev 1'),
    ('Elev 2'),
    ('Elev 3'),
    ('Elev 4'),
    ('Elev 5'),
    ('Elev 6'),
    ('Elev 7'),
    ('Elev 8'),
    ('Elev 9'),
    ('Elev 10'),
    ('Elev 11'),
    ('Elev 12'),
    ('Elev 13'),
    ('Elev 14'),
    ('Elev 15'),
    ('Elev 16'),
    ('Elev 17'),
    ('Elev 18'),
    ('Elev 19'),
    ('Elev 20'),
    ('Elev 21'),
    ('Elev 22'),
    ('Elev 23'),
    ('Elev 24'),
    ('Elev 25'),
    ('Elev 26'),
    ('Elev 27'),
    ('Elev 28'),
    ('Elev 29')
ON CONFLICT DO NOTHING;
