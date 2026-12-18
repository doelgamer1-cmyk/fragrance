create table if not exists users (
  id serial primary key,
  email text unique not null,
  name text not null,
  pass_hash text not null,
  role text not null default 'buyer' check (role in ('buyer','seller','admin')),
  verified boolean not null default false,
  email_verified boolean not null default false,
  location text,
  created_at timestamptz not null default now()
);

create table if not exists perfumes (
  id serial primary key,
  name text not null,
  brand text not null,
  concentration text,
  release_year int,
  notes text,
  sizes int[] not null default '{}',
  created_at timestamptz not null default now()
);
create index if not exists perfumes_brand_idx on perfumes (lower(brand));
create index if not exists perfumes_name_idx on perfumes (lower(name));

create table if not exists listings (
  id serial primary key,
  kind text not null check (kind in ('decant','partial','resale','other')),
  perfume_id int not null references perfumes(id) on delete cascade,
  seller_id int not null references users(id) on delete cascade,
  price int not null check (price > 0),
  details jsonb not null default '{}',
  sold boolean not null default false,
  created_at timestamptz not null default now()
);
create index if not exists listings_perfume_idx on listings (perfume_id, kind);
create index if not exists listings_seller_idx on listings (seller_id);

create table if not exists isos (
  id serial primary key,
  user_id int not null references users(id) on delete cascade,
  perfume text not null,
  purchase_type text not null default 'Any',
  qty text,
  min_budget int,
  max_budget int,
  expires_on date,
  status text not null default 'open' check (status in ('open','fulfilled','cancelled')),
  created_at timestamptz not null default now()
);
create index if not exists isos_user_idx on isos (user_id);

create table if not exists iso_offers (
  id serial primary key,
  iso_id int not null references isos(id) on delete cascade,
  user_id int not null references users(id) on delete cascade,
  text text not null,
  created_at timestamptz not null default now()
);
create index if not exists iso_offers_iso_idx on iso_offers (iso_id);

create table if not exists email_otps (
  email text primary key,
  code_hash text not null,
  expires_at timestamptz not null,
  attempts int not null default 0,
  last_sent timestamptz not null default now()
);

create table if not exists listing_images (
  id serial primary key,
  listing_id int not null references listings(id) on delete cascade,
  mime text not null,
  data bytea not null,
  created_at timestamptz not null default now()
);
create index if not exists listing_images_listing_idx on listing_images (listing_id);

create table if not exists reviews (
  id serial primary key,
  seller_id int not null references users(id) on delete cascade,
  reviewer_id int not null references users(id) on delete cascade,
  rating int not null check (rating between 1 and 5),
  comment text,
  created_at timestamptz not null default now(),
  unique (seller_id, reviewer_id)
);

create table if not exists escrow_requests (
  id serial primary key,
  user_id int not null references users(id) on delete cascade,
  listing_id int references listings(id) on delete set null,
  note text,
  created_at timestamptz not null default now()
);
