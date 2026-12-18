create table users (
    id              uuid         primary key,
    email           varchar(254),           -- null for social accounts whose provider gave no usable email
    password_hash   varchar(200),           -- null for social-only accounts
    display_name    varchar(100) not null,
    enabled         boolean      not null default true,
    failed_attempts integer      not null default 0,
    locked_until    timestamptz,
    created_at      timestamptz  not null,
    updated_at      timestamptz  not null,
    version         bigint       not null default 0
);
-- Emails are stored lower-cased; unique among accounts that have one.
create unique index uq_users_email on users (email) where email is not null;

create table user_roles (
    user_id uuid        not null references users (id) on delete cascade,
    role    varchar(20) not null check (role in ('USER', 'ADMIN')),
    primary key (user_id, role)
);

-- A user can sign in with several external identities.
create table oauth_accounts (
    id               bigserial    primary key,
    user_id          uuid         not null references users (id) on delete cascade,
    provider         varchar(30)  not null,
    provider_user_id varchar(100) not null,
    email            varchar(254),
    linked_at        timestamptz  not null,
    constraint uq_oauth_identity unique (provider, provider_user_id)
);
create index idx_oauth_accounts_user on oauth_accounts (user_id);

-- Refresh tokens are opaque random strings; only their SHA-256 hash is stored.
-- Every refresh creates a new token in the same family and revokes the old one.
create table refresh_tokens (
    id          uuid         primary key,
    user_id     uuid         not null references users (id) on delete cascade,
    family_id   uuid         not null,
    token_hash  varchar(64)  not null,
    issued_at   timestamptz  not null,
    expires_at  timestamptz  not null,
    revoked_at  timestamptz,
    replaced_by uuid,
    constraint uq_refresh_token_hash unique (token_hash)
);
create index idx_refresh_tokens_family on refresh_tokens (family_id) where revoked_at is null;
create index idx_refresh_tokens_user   on refresh_tokens (user_id)   where revoked_at is null;

-- One-time codes handed to the front end after a social login, exchanged for tokens.
create table login_codes (
    code_hash  varchar(64) primary key,
    user_id    uuid        not null references users (id) on delete cascade,
    expires_at timestamptz not null,
    used_at    timestamptz
);
