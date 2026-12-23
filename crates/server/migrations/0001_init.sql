CREATE TABLE users (
    id text PRIMARY KEY,
    login text NOT NULL,
    normalized text NOT NULL UNIQUE,
    password_phc text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- One active desktop per account. A fresh login revokes the previous session.
CREATE TABLE sessions (
    user_id text PRIMARY KEY REFERENCES users,
    access_hash bytea NOT NULL UNIQUE,
    refresh_hash bytea NOT NULL UNIQUE,
    access_until timestamptz NOT NULL,
    refresh_until timestamptz NOT NULL
);

CREATE TABLE contacts (
    lo text NOT NULL REFERENCES users,
    hi text NOT NULL REFERENCES users,
    requester text NOT NULL,
    status text NOT NULL CHECK(status IN ('pending','accepted','rejected','removed')),
    CHECK (lo < hi AND requester IN (lo,hi)),
    PRIMARY KEY (lo,hi)
);
CREATE INDEX contacts_by_hi ON contacts(hi);

CREATE TABLE rooms (
    id text PRIMARY KEY,
    creator text NOT NULL REFERENCES users,
    guest text NOT NULL REFERENCES users,
    request_id text NOT NULL,
    cipher int NOT NULL CHECK (cipher BETWEEN 1 AND 2),
    mode int NOT NULL CHECK (mode BETWEEN 1 AND 7),
    padding int NOT NULL CHECK (padding BETWEEN 1 AND 4),
    status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','active','closed')),
    created_at timestamptz NOT NULL DEFAULT now(),
    closed_at timestamptz,
    CHECK (creator <> guest),
    UNIQUE (creator,request_id)
);
CREATE UNIQUE INDEX one_open_room ON rooms(least(creator,guest), greatest(creator,guest)) WHERE status <> 'closed';
CREATE INDEX rooms_by_guest ON rooms(guest);

CREATE TABLE devices (
    user_id text PRIMARY KEY REFERENCES users,
    dh bytea NOT NULL CHECK(octet_length(dh)=65),
    signing bytea NOT NULL CHECK(octet_length(signing)=32),
    version bigint NOT NULL DEFAULT 1
);

CREATE TABLE prekeys (
    owner text NOT NULL REFERENCES devices,
    version bigint NOT NULL,
    opk_id bigint NOT NULL,
    signed_id bigint NOT NULL,
    signed_key bytea NOT NULL,
    signature bytea NOT NULL,
    opk bytea NOT NULL,
    PRIMARY KEY(owner,version,opk_id),
    UNIQUE(owner,opk)
);

CREATE TABLE claims (
    room_id text PRIMARY KEY REFERENCES rooms,
    owner text NOT NULL,
    version bigint NOT NULL,
    opk_id bigint NOT NULL,
    FOREIGN KEY(owner,version,opk_id) REFERENCES prekeys,
    UNIQUE(owner,version,opk_id)
);
