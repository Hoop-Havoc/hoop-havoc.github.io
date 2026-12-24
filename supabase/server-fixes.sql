-- Hoop Havoc server fixes (Dec 12, 2026, v211). Applied in Supabase as one migration. Safe to run again.
-- Covers the server items left in the Dec 7 security and bug check:
--   1. The username word list from username-moderation.sql, which had never been applied: names that break the rules
--      can't be stored in a save or shown on the leaderboard. (The optional AI check in that file stays off.)
--   2. Lobby chat on the server: hh_chat_say sets who sent a message and their name from the login, with the rate limit,
--      repeat check and bans; hh_chat_since serves recent messages. Players no longer send each other messages or history.
--   3. Who's online names: hh_who_tag gives each signed-in player or guest a signed tag for their presence entry, and
--      hh_who turns tags into the name from that player's checked save, so a name can't be faked.
--   4. Tidy-ups from the security advisor: fixed search_path on helper functions, unused write policies and grants removed.

do $$ begin
  if to_regclass('public.leaderboard') is null or to_regclass('public.saves') is null or to_regprocedure('public.hh_n(jsonb, text)') is null then
    raise exception 'WRONG PROJECT or secure-saves.sql not run yet: use the project whose URL has sylhrqjtktxifjkptvdm.';
  end if;
end $$;

-- ================= 1. usernames =================
create or replace function public.hh_name_bad(n text) returns boolean
language plpgsql immutable set search_path = public, pg_temp as $$
declare
  -- innocent words that contain a blocked root: taken out before matching
  safe constant text[] := array['peacock', 'hancock', 'babcock', 'woodcock', 'shuttlecock', 'cockpit', 'cocktail', 'cockatoo', 'cockatiel', 'cockroach', 'cockney', 'cocky', 'nigeria', 'hitchcock', 'dickens', 'dickinson', 'dickson', 'grape', 'drape', 'scrape', 'therap', 'parapet', 'trapeze', 'rapeseed', 'raccoon', 'racoon', 'cocoon', 'tycoon', 'scrap', 'swank', 'basemen', 'casemen', 'pakistan', 'sexton', 'shitake', 'shiitake', 'scunthorpe', 'cumber', 'cumul', 'circum', 'document', 'snigger', 'class', 'glass', 'grass', 'brass', 'bass', 'pass', 'mass', 'lass', 'sass', 'assassin', 'assist', 'assum', 'assault', 'asset', 'assemb', 'assign', 'assert', 'assess', 'associat', 'assort', 'assur', 'cassie', 'cassid', 'embarrass', 'harass', 'compass', 'jackassin'];
  -- blocked anywhere in the name (after leetspeak, spacing and repeated letters are folded)
  roots constant text[] := array['fuck', 'fuk', 'fuq', 'fck', 'fcuk', 'fvck', 'fxck', 'fuxk', 'fukk', 'fking', 'fkin', 'motherf', 'shit', 'shyt', 'bitch', 'biatch', 'biotch', 'btch', 'cunt', 'kunt', 'nigg', 'nigga', 'niglet', 'reggin', 'faggot', 'fagg', 'fagot', 'whore', 'slut', 'skank', 'twat', 'wank', 'retard', 'rtard', 'retrd', 'dildo', 'porn', 'pussy', 'pusy', 'penis', 'vagina', 'vagene', 'boob', 'titty', 'titties', 'tits', 'cumshot', 'cumslut', 'jizz', 'semen', 'horny', 'milf', 'hentai', 'nude', 'naked', 'sexy', 'xxx', 'orgasm', 'blowjob', 'handjob', 'rimjob', 'bdsm', 'rape', 'rapist', 'molest', 'pedo', 'incest', 'nazi', 'hitler', 'heilhit', 'siegheil', 'swastika', 'kkk', 'chink', 'gook', 'kike', 'wetback', 'beaner', 'coon', 'raghead', 'towelhead', 'tranny', 'dyke', 'paki', 'lesbo', 'mongoloid', 'negroid', 'damn', 'goddam', 'piss', 'crap', 'bastard', 'bollock', 'asshole', 'ashole', 'azzhole', 'asshat', 'asswipe', 'arsehole', 'dick', 'dck', 'cock', 'kock', 'boner', 'erection', 'testicle', 'scrotum', 'killyourself', 'hoophavoc', 'moderator'];
  -- blocked when they are the whole name
  whole constant text[] := array['ass', 'asses', 'arse', 'sht', 'cnt', 'fgt', 'fag', 'fags', 'cum', 'cums', 'sex', 'kys', 'kms', 'stfu', 'wtf', 'gtfo', 'fu', 'fk', 'dik', 'diks', 'homo', 'homos', 'spic', 'spics', 'hoe', 'hoes', 'thot', 'nig', 'nigs', 'negro', 'anal', 'anus', 'admin', 'mod', 'mods', 'staff', 'owner', 'dev', 'official'];
  rx constant text[] := array['n[iy]+g(a|ah|uh|er|r|az|uz|ez|ers)', 'n[aeiyl]*g[aeiouy]*g[aeiouy]*(a|er|r|uh|ah|az|as|uz)', 'n(ee|ii|ea)+g+(a|ah|uh|er|r|az)', 'n[iy]+(kk|bb|qq|cc)(a|er|uh|r|as)', '^(ass|arse)(es|hat|face|clown|kiss|lick|munch|wipe)', '(dumb|jack|bad|smart|fat|lard|kiss|kick|my|your|big|wise|half|lazy|hard)(ass|arse)', '^cum(s|shot|slut|dump|bucket|lord)', '^sex(t(?!on|an)|y|ual|toy|slave|god)', '^spick?s?$', '^homos?(exual)?$', '^admin|admin$', '^(the)?(real)?(admin|owner|staff|moderator|developer)'];
  base text; r0 text; r text; f text; one text; w text; piece text; s text;
begin
  if n is null or n = '' then return false; end if;
  if n ~ '1488' or n ~* '^(hh|heil|sieg)[a-z_]*88$' then return true; end if;
  base := translate(lower(n), 'ıіаеорсухкмтнв', 'iiaeopcyxkmthb');
  base := regexp_replace(normalize(base, NFKD), '[\u0300-\u036f]', '', 'g');
  foreach one in array array['i', 'l'] loop   -- a 1 or | can stand for i or l
    r0 := regexp_replace(translate(base, '0123456789@$!|+€£', 'o' || one || 'zeasgtbgasi' || one || 'tel'), '[^a-z]', '', 'g');
    foreach r in array array[r0, replace(r0, 'ph', 'f')] loop
      -- a whitelisted word on its own (Nigeria, Assess) is always fine; Sexton passes the fixed sex pattern
      if not (r = any (safe)) and exists (select 1 from unnest(rx) x where r ~ x) then return true; end if;
      foreach s in array safe loop r := replace(r, s, '_'); end loop;
      foreach f in array array[r, regexp_replace(r, '(.)\1+', '\1', 'g'), regexp_replace(r, 'ck|c|q', 'k', 'g')] loop
        w := replace(f, '_', '');
        continue when w = '';
        if w = any (whole) then return true; end if;
        foreach piece in array array_append(string_to_array(f, '_'), w) loop
          continue when piece = '';
          if exists (select 1 from unnest(roots) x where strpos(piece, x) > 0) then return true; end if;
          if exists (select 1 from unnest(rx) x where piece ~ x) then return true; end if;
        end loop;
      end loop;
    end loop;
  end loop;
  return false;
end $$;


create table if not exists public.name_checks (
  name     text primary key,
  ok       boolean,
  why      text,
  asked_by uuid,
  asked_at timestamptz not null default now()
);
alter table public.name_checks enable row level security;
revoke all on public.name_checks from anon, authenticated;

create or replace function public.hh_name_ok(n text) returns boolean
language sql stable security definer set search_path = public, pg_temp as $$
  select coalesce(n, '') ~ '^[A-Za-z0-9_]{3,16}$' and lower(n) not in ('player', 'guest') and not public.hh_name_bad(n)
     and not exists (select 1 from public.name_checks c where c.name = lower(n) and c.ok = false)
$$;

-- the optional AI check: does nothing until the hh-name Edge Function is deployed and a name_ai_url row is added to hh_config
create or replace function public.hh_name_ask(n text, who uuid) returns void
language plpgsql security definer set search_path = public, pg_temp as $$
declare url text; sec text;
begin
  select v into url from public.hh_config where k = 'name_ai_url';
  if url is null or not public.hh_name_ok(n) then return; end if;
  insert into public.name_checks (name, asked_by) values (lower(n), who)
    on conflict (name) do update set asked_at = now(), asked_by = excluded.asked_by
    where public.name_checks.ok is null and public.name_checks.asked_at < now() - interval '1 hour';
  if not found then return; end if;
  select v into sec from public.hh_config where k = 'name_secret';
  begin
    execute 'select net.http_post(url := $1, body := $2, headers := $3)'
      using url, jsonb_build_object('name', n), jsonb_build_object('Content-Type', 'application/json', 'x-hh-secret', sec);
  exception when others then null;
  end;
end $$;

create or replace function public.hh_name_verdict(n text, ok boolean, why text) returns void
language plpgsql security definer set search_path = public, pg_temp as $$
begin
  insert into public.name_checks (name, ok, why) values (lower(n), ok, left(why, 200))
    on conflict (name) do update set ok = excluded.ok, why = excluded.why;
  if not ok then perform public.hh_name_strip(n); end if;
end $$;

create or replace function public.hh_name_strip(n text) returns void
language plpgsql security definer set search_path = public, pg_temp as $$
begin
  delete from public.leaderboard where lower(username) = lower(n);
  update public.saves set data = data || '{"username":""}'::jsonb where lower(data ->> 'username') = lower(n);
  update auth.users set raw_user_meta_data = raw_user_meta_data - 'username' where lower(raw_user_meta_data ->> 'username') = lower(n);
end $$;

create or replace function public.hh_saves_name() returns trigger
language plpgsql security definer set search_path = public, pg_temp as $$
declare nm text := new.data ->> 'username';
begin
  if coalesce(nm, '') <> '' and nm ~ '^[A-Za-z0-9_]{3,16}$' and not public.hh_name_ok(nm) then
    new.data := new.data || '{"username":""}'::jsonb;
  elsif coalesce(nm, '') <> '' and public.hh_name_bad(nm) then
    new.data := new.data || '{"username":""}'::jsonb;
  end if;
  return new;
end $$;
drop trigger if exists hh_saves_name on public.saves;
create trigger hh_saves_name before insert or update of data on public.saves for each row execute function public.hh_saves_name();

create or replace function public.hh_board(p_uid uuid, d jsonb) returns void
language plpgsql security definer set search_path = public, pg_temp as $$
declare nm text := coalesce(d ->> 'username', ''); car jsonb := public.hh_obj(d, 'car');
begin
  if public.hh_n(d, 'xp') <= 0 or not public.hh_name_ok(nm) then
    delete from public.leaderboard where user_id = p_uid; return;
  end if;
  perform public.hh_name_ask(nm, p_uid);
  insert into public.leaderboard (user_id, username, level, xp, wins, cups, greens, dunks, updated_at)
  values (p_uid, nm, public.hh_level(public.hh_n(d, 'xp')), floor(public.hh_n(d, 'xp')),
          floor(public.hh_n(car, 'wins')), floor(public.hh_n(car, 'cups')), floor(public.hh_n(car, 'greens')), floor(public.hh_n(car, 'dunks')), now())
  on conflict (user_id) do update set username = excluded.username, level = excluded.level, xp = excluded.xp, wins = excluded.wins,
    cups = excluded.cups, greens = excluded.greens, dunks = excluded.dunks, updated_at = now();
end $$;

-- names already in use that break the rules lose them (none did on Dec 12, 2026)
do $$ declare r record; begin
  for r in select distinct data ->> 'username' n from public.saves where coalesce(data ->> 'username', '') <> ''
           union select username from public.leaderboard loop
    if public.hh_name_bad(r.n) then perform public.hh_name_strip(r.n); end if;
  end loop;
end $$;
delete from public.leaderboard where not public.hh_name_ok(username);

-- the checked name a player shows as (save username, if it passes every rule), or null
create or replace function public.hh_shown_name(p_uid uuid) returns text
language sql stable security definer set search_path = public, pg_temp as $$
  select case when public.hh_name_ok(n) and not exists (select 1 from public.hh_banned_names b where b.name = lower(n))
              and not exists (select 1 from public.hh_banned b where b.user_id = p_uid) then n end
  from (select nullif(btrim(s.data ->> 'username'), '') n from public.saves s where s.user_id = p_uid) x
$$;

-- ================= 2. lobby chat =================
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
revoke all on public.hh_chat from anon, authenticated;

drop function if exists public.hh_chat_say(text, text);
create or replace function public.hh_chat_say(body text, rc text default null) returns jsonb
language plpgsql security definer set search_path = public, pg_temp as $$
declare
  uid uuid := auth.uid(); t text; nm text; g boolean := false; last_t timestamptz; n30 int; last_b text; r public.hh_chat;
begin
  if uid is null then raise exception 'not signed in' using errcode = '28000'; end if;
  if exists (select 1 from public.hh_banned b where b.user_id = uid) then raise exception 'banned' using errcode = '42501'; end if;
  t := regexp_replace(coalesce(body, ''), '[\u0001-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]', '', 'g');
  t := left(btrim(regexp_replace(t, '\s+', ' ', 'g')), 120);
  if t = '' then raise exception 'empty message' using errcode = '22023'; end if;
  rc := nullif(upper(btrim(coalesce(rc, ''))), '');
  if rc is not null and rc !~ '^[A-Z0-9]{4,8}$' then rc := null; end if;
  perform pg_advisory_xact_lock(hashtext('hh_chat:' || uid::text));
  select max(c.created_at), count(*) into last_t, n30 from public.hh_chat c where c.user_id = uid and c.created_at > now() - interval '30 seconds';
  if (last_t is not null and last_t > now() - interval '2 seconds') or n30 >= 5 then raise exception 'slow down' using errcode = 'P0001', hint = 'wait'; end if;
  select lower(c.body) into last_b from public.hh_chat c where c.user_id = uid and c.created_at > now() - interval '30 seconds' order by c.created_at desc limit 1;
  if last_b = lower(t) then raise exception 'repeat' using errcode = 'P0001', hint = 'repeat'; end if;
  nm := public.hh_shown_name(uid);
  if nm is null then nm := 'Guest ' || (1000 + abs(hashtext(uid::text)) % 9000)::text; g := true; end if;
  insert into public.hh_chat (user_id, name, guest, body, rc) values (uid, nm, g, t, rc) returning * into r;
  delete from public.hh_chat where created_at < now() - interval '2 days';
  return jsonb_build_object('id', r.id, 'u', 's:' || r.user_id::text, 'n', r.name, 'g', r.guest, 't', r.body, 'rc', r.rc,
                            'at', (extract(epoch from r.created_at) * 1000)::bigint);
end $$;

drop function if exists public.hh_chat_since(bigint);
create or replace function public.hh_chat_since(after bigint default 0) returns table (id bigint, u text, n text, g boolean, t text, rc text, at bigint)
language sql stable security definer set search_path = public, pg_temp as $$
  select x.id, x.u, x.n, x.g, x.t, x.rc, x.at from (
    select c.id, 's:' || c.user_id::text as u, c.name as n, c.guest as g, c.body as t, c.rc,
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

-- ================= 3. who's online =================
insert into public.hh_config (k, v) values ('who_secret', encode(extensions.gen_random_bytes(32), 'hex')) on conflict (k) do nothing;

-- a tag for this player's presence entry: their id, when it runs out, and a signature only the server can make
create or replace function public.hh_who_tag() returns text
language plpgsql stable security definer set search_path = public, pg_temp as $$
declare uid uuid := auth.uid(); ex bigint; sec text; msg text;
begin
  if uid is null then return null; end if;
  select v into sec from public.hh_config where k = 'who_secret';
  ex := floor(extract(epoch from now() + interval '24 hours'));
  msg := uid::text || '.' || ex::text;
  return msg || '.' || encode(extensions.hmac(msg, sec, 'sha256'), 'hex');
end $$;

-- the names behind up to 60 tags (a tag that's faked, expired or for a player with no allowed name gets null)
create or replace function public.hh_who(tags text[]) returns table (tag text, n text)
language plpgsql stable security definer set search_path = public, pg_temp as $$
declare sec text; x text; p text[]; uid uuid;
begin
  select v into sec from public.hh_config where k = 'who_secret';
  foreach x in array coalesce(tags[1:60], '{}') loop
    tag := left(x, 200); n := null;
    p := string_to_array(tag, '.');
    if array_length(p, 1) = 3 and p[1] ~ '^[0-9a-f-]{36}$' and p[2] ~ '^[0-9]{9,11}$' and p[2]::bigint > extract(epoch from now())
       and p[3] = encode(extensions.hmac(p[1] || '.' || p[2], sec, 'sha256'), 'hex') then
      uid := p[1]::uuid; n := public.hh_shown_name(uid);
    end if;
    return next;
  end loop;
end $$;

-- ================= 4. tidy-ups =================
alter function public.hh_n(jsonb, text) set search_path = public, pg_temp;
alter function public.hh_obj(jsonb, text) set search_path = public, pg_temp;
alter function public.hh_level(numeric) set search_path = public, pg_temp;
alter function public.hh_merge(jsonb, jsonb) set search_path = public, pg_temp;
alter function public.hh_check(jsonb, jsonb, jsonb, numeric) set search_path = public, pg_temp;
-- players write the leaderboard and saves only through hh_save (secure-saves.sql); these old policies had no grant behind them
drop policy if exists "add your own row" on public.leaderboard;
drop policy if exists "update your own row" on public.leaderboard;
drop policy if exists "insert own save" on public.saves;
drop policy if exists "update own save" on public.saves;
do $$ declare t text; begin
  foreach t in array array['leaderboard', 'saves', 'subscriptions', 'stripe_events'] loop
    if to_regclass('public.' || t) is not null then execute format('revoke truncate, references, trigger on public.%I from anon, authenticated', t); end if;
  end loop;
end $$;

-- ================= who may call what =================
revoke execute on function public.hh_name_bad(text), public.hh_name_ok(text), public.hh_name_ask(text, uuid), public.hh_name_verdict(text, boolean, text),
  public.hh_name_strip(text), public.hh_saves_name(), public.hh_board(uuid, jsonb), public.hh_shown_name(uuid),
  public.hh_chat_say(text, text), public.hh_chat_since(bigint), public.hh_chat_wipe(text), public.hh_who_tag(), public.hh_who(text[])
  from public, anon, authenticated;
grant execute on function public.hh_name_bad(text), public.hh_name_ok(text), public.hh_name_verdict(text, boolean, text) to service_role;
grant select, insert, update on public.name_checks to service_role;
grant execute on function public.hh_chat_say(text, text), public.hh_who_tag() to authenticated;
grant execute on function public.hh_chat_since(bigint), public.hh_who(text[]) to anon, authenticated;
