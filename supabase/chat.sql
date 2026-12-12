-- Hoop Havoc lobby chat on the server (prepared 2026-12-12, NOT applied yet, and the game doesn't use it yet).
-- Closes the "Lobby chat has no real identity" item in the security check: today chat messages are broadcast by the
-- players themselves on the public Realtime channel, so anyone can post as anyone, dodge mutes and the rate limit,
-- and feed fake history to newcomers.
-- With this file:
--   hh_chat_say(body, rc)  (signed-in player or guest) posts a message. The server sets who sent it (from the login,
--                          never from the message), the name (the checked username from the player's save, or Guest NNNN),
--                          the time, and enforces the rate limit (2 s apart, 5 per 30 s), a repeat check, the length limit,
--                          and bans (public.hh_banned).
--   hh_chat_since(after)   (anyone) the last hour of messages newer than id `after`, at most 25. This replaces the
--                          history players used to send each other.
-- The game then only broadcasts a "chat-new" ping on the channel; everyone who hears it fetches from hh_chat_since,
-- so a faked ping shows nothing.
-- Run AFTER secure-saves.sql, username-moderation.sql and anti-cheat.sql. Safe to run again.

do $$ begin
  if to_regclass('public.saves') is null or to_regprocedure('public.hh_n(jsonb, text)') is null then
    raise exception 'WRONG PROJECT or setup missing: pick the project whose URL has sylhrqjtktxifjkptvdm (main branch), and run secure-saves.sql there first.';
  end if;
end $$;

create table if not exists public.hh_banned_names (name text primary key, at timestamptz not null default now());
alter table public.hh_banned_names enable row level security;
revoke all on public.hh_banned_names from anon, authenticated;
create table if not exists public.hh_banned (user_id uuid primary key, name text, why text, at timestamptz not null default now());
alter table public.hh_banned enable row level security;
revoke all on public.hh_banned from anon, authenticated;

create table if not exists public.hh_chat (
  id         bigint generated always as identity primary key,
  user_id    uuid not null references auth.users (id) on delete cascade,
  name       text not null check (char_length(name) between 1 and 20),
  guest      boolean not null default false,
  body       text not null check (char_length(body) between 1 and 120),
  rc         text check (rc is null or rc ~ '^[A-Z0-9]{4,8}$'),
  created_at timestamptz not null default now()
);
create index if not exists hh_chat_user_time on public.hh_chat (user_id, created_at desc);
create index if not exists hh_chat_time on public.hh_chat (created_at desc);
alter table public.hh_chat enable row level security;
revoke all on public.hh_chat from anon, authenticated;   -- players only reach it through the two functions below

create or replace function public.hh_chat_say(body text, rc text default null) returns bigint
language plpgsql security definer set search_path = public, pg_temp as $$
declare
  uid uuid := auth.uid(); anon boolean := coalesce((auth.jwt() ->> 'is_anonymous')::boolean, false);
  t text; nm text; bad boolean; last_t timestamptz; n30 int; last_b text; new_id bigint;
begin
  if uid is null then raise exception 'not signed in' using errcode = '28000'; end if;
  if exists (select 1 from public.hh_banned b where b.user_id = uid) then raise exception 'banned' using errcode = '42501'; end if;
  -- tidy: no control or invisible characters, one space between words, at most 120 characters
  t := regexp_replace(coalesce(body, ''), '[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁠-⁯﻿]', '', 'g');
  t := left(btrim(regexp_replace(t, '\s+', ' ', 'g')), 120);
  if t = '' then raise exception 'empty message' using errcode = '22023'; end if;
  rc := nullif(upper(btrim(coalesce(rc, ''))), '');
  if rc is not null and rc !~ '^[A-Z0-9]{4,8}$' then rc := null; end if;
  -- rate limit and repeat check, per player
  perform pg_advisory_xact_lock(hashtext('hh_chat:' || uid::text));
  select max(created_at), count(*) filter (where created_at > now() - interval '30 seconds') into last_t, n30
    from public.hh_chat where user_id = uid and created_at > now() - interval '30 seconds';
  if last_t is not null and last_t > now() - interval '2 seconds' then raise exception 'slow down' using errcode = 'P0001', hint = 'wait'; end if;
  if n30 >= 5 then raise exception 'slow down' using errcode = 'P0001', hint = 'wait'; end if;
  select lower(c.body) into last_b from public.hh_chat c where c.user_id = uid and c.created_at > now() - interval '30 seconds' order by c.created_at desc limit 1;
  if last_b = lower(t) then raise exception 'repeat' using errcode = 'P0001', hint = 'repeat'; end if;
  -- the name comes from the player's checked save, never from the message
  if not anon then
    select nullif(btrim(s.data ->> 'username'), '') into nm from public.saves s where s.user_id = uid;
    if nm is not null and (char_length(nm) > 20 or nm ~ '[<>]'
        or exists (select 1 from public.hh_banned_names b where b.name = lower(nm))) then nm := null; end if;
    if nm is not null and to_regprocedure('public.hh_name_bad(text)') is not null then   -- the word list from username-moderation.sql
      execute 'select public.hh_name_bad($1)' into bad using nm;
      if bad then nm := null; end if;
    end if;
  end if;
  if nm is null then nm := 'Guest ' || (1000 + abs(hashtext(uid::text)) % 9000)::text; anon := true; end if;
  insert into public.hh_chat (user_id, name, guest, body, rc) values (uid, nm, anon, t, rc) returning id into new_id;
  delete from public.hh_chat where created_at < now() - interval '2 days';   -- keep the table small
  return new_id;
end $$;

-- the last hour, newest 25, oldest first. u is the sender's id, which mutes key on (it can't be changed without a new login)
create or replace function public.hh_chat_since(after bigint default 0) returns table (id bigint, u text, n text, g boolean, t text, rc text, at bigint)
language sql stable security definer set search_path = public, pg_temp as $$
  select x.id, x.u, x.n, x.g, x.t, x.rc, x.at from (
    select c.id, (case when c.guest then 'g:' else 'u:' end) || c.user_id::text as u, c.name as n, c.guest as g, c.body as t, c.rc,
           (extract(epoch from c.created_at) * 1000)::bigint as at
    from public.hh_chat c
    where c.id > coalesce(after, 0) and c.created_at > now() - interval '1 hour'
      and not exists (select 1 from public.hh_banned b where b.user_id = c.user_id)
    order by c.id desc limit 25) x
  order by x.id;
$$;

-- remove everything someone said (pair with select public.hh_ban('name', 'why'))
create or replace function public.hh_chat_wipe(n text) returns int
language sql security definer set search_path = public, pg_temp as $$
  with d as (delete from public.hh_chat c where lower(c.name) = lower(n) returning 1) select count(*)::int from d;
$$;

revoke execute on function public.hh_chat_say(text, text), public.hh_chat_since(bigint), public.hh_chat_wipe(text) from public, anon, authenticated;
grant execute on function public.hh_chat_say(text, text) to authenticated;
grant execute on function public.hh_chat_since(bigint) to anon, authenticated;
