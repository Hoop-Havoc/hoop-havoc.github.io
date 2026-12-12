-- Hoop Havoc anti-cheat (2026-12-12): closes the hole easy_hk used to reach level 100, and removes easy_hk.
-- Run AFTER secure-saves.sql (and after username-moderation.sql if you use it). If you ever run those again, run this after them.
-- Open https://supabase.com/dashboard/project/sylhrqjtktxifjkptvdm/sql/new (the game's project), paste, Run. Safe to run again.
--
-- The hole: a player's FIRST save could bring an "old on-device save" across with up to level 100 of XP, and until
-- 2026-12-21 that was allowed for anyone. Making a fresh guest is free, so putting a fake 'hh-save' in the browser's
-- storage (or calling hh_save by hand) and reloading gave level 100 straight away.
-- The fix:
--   1. no more imports: every first save starts from the small new-player allowance
--   2. on top of the per-second allowance, XP can rise by at most 40,000 a day (a long day of real play),
--      so even a script that saves nonstop needs days, not hours, to climb
--   3. banned players (public.hh_banned) can't save, merge or appear on the board
--   4. easy_hk is banned, their save and leaderboard row are wiped, and the name is blocked
--   5. later, to ban someone else: select public.hh_ban('their_name', 'why');
-- The table at the end lists other new players (account made after 2026-12-07) at level 25 or higher, to look over.

do $$ begin
  if to_regclass('public.saves') is null or to_regclass('public.hh_config') is null or to_regprocedure('public.hh_n(jsonb, text)') is null then
    raise exception 'WRONG PROJECT or setup missing: pick the project whose URL has sylhrqjtktxifjkptvdm (main branch), and run secure-saves.sql there first.';
  end if;
end $$;

-- banned names, kept here too so this works even if username-moderation.sql was never run
create table if not exists public.hh_banned_names (name text primary key, at timestamptz not null default now());
alter table public.hh_banned_names enable row level security;
revoke all on public.hh_banned_names from anon, authenticated;

-- saves can't keep a banned name
create or replace function public.hh_saves_banned_name() returns trigger
language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if exists (select 1 from public.hh_banned_names b where b.name = lower(coalesce(new.data ->> 'username', ''))) then
    new.data := new.data || '{"username":""}'::jsonb;
  end if;
  return new;
end $$;
drop trigger if exists hh_saves_banned_name on public.saves;
create trigger hh_saves_banned_name before insert or update of data on public.saves for each row execute function public.hh_saves_banned_name();

-- ---------- 1. imports are over ----------
update public.hh_config set v = '2000-01-01T00:00:00Z' where k = 'import_before';
update public.hh_config set v = now()::text where k = 'import_until' and v::timestamptz > now();

-- ---------- banned players ----------
create table if not exists public.hh_banned (
  user_id uuid primary key,
  name    text,
  why     text,
  at      timestamptz not null default now()
);
alter table public.hh_banned enable row level security;
revoke all on public.hh_banned from anon, authenticated;

-- ---------- 2. the save check, now with a daily XP ceiling ----------
create or replace function public.hh_check(old jsonb, nw jsonb, bank jsonb, secs numeric) returns jsonb
language plpgsql immutable as $$
declare
  -- key, per second, ceiling   (xpd = XP per day: 40,000 a day)
  caps constant jsonb := '{"xp":[7,5000],"xpd":[0.463,40000],"coins":[10,8000],"wins":[0.025,6],"cups":[0.0056,2],"greens":[0.1,60],"dunks":[0.1,60],"ach":[0.05,15]}';
  d jsonb := nw; nb jsonb := '{}'; k text; avail numeric; o numeric; n numeric; g numeric;
  ocar jsonb := public.hh_obj(old, 'car'); ncar jsonb := public.hh_obj(nw, 'car');
  oach jsonb := public.hh_obj(old, 'ach'); nach jsonb := public.hh_obj(nw, 'ach'); added int := 0;
  ob jsonb := public.hh_obj(old, 'bought'); om jsonb := public.hh_obj(old, 'meters');
  nbt jsonb := public.hh_obj(nw, 'bought'); nm jsonb := public.hh_obj(nw, 'meters'); newItems int; spend numeric;
  meter_price constant jsonb := '{"classic":0,"original":0,"slim":250,"flame":300,"ice":300,"blocks":400,"dots":450,"neon":500,"pinkneon":500,"thermo":550,"gold":600,"rails":600,"equalizer":650,"arc":700,"chevrons":750,"rainbowarc":900,"lava":1100,"halo":1200,"galaxy":1500,"ember":700,"sunset":800,"toxic":850,"mintring":950,"frost":1000,"royal":1300,"diamond":3000}';
begin
  secs := greatest(0, least(coalesce(secs, 0), 86400));
  for k in select jsonb_object_keys(caps) loop
    o := coalesce((bank ->> k)::numeric, (caps -> k ->> 1)::numeric);
    avail := least((caps -> k ->> 1)::numeric, o + (caps -> k ->> 0)::numeric * secs);   -- never above the ceiling
    nb := nb || jsonb_build_object(k, avail);
  end loop;

  -- XP never goes down and can only rise by what both allowances hold
  o := public.hh_n(old, 'xp'); n := greatest(o, public.hh_n(nw, 'xp'));
  g := least(n - o, (nb ->> 'xp')::numeric, (nb ->> 'xpd')::numeric);
  d := d || jsonb_build_object('xp', floor(o + g));
  nb := nb || jsonb_build_object('xp', (nb ->> 'xp')::numeric - g, 'xpd', (nb ->> 'xpd')::numeric - g);

  foreach k in array array['wins', 'cups', 'greens', 'dunks'] loop
    o := public.hh_n(ocar, k); n := greatest(o, public.hh_n(ncar, k)); g := least(n - o, floor((nb ->> k)::numeric));
    ncar := ncar || jsonb_build_object(k, o + g); nb := nb || jsonb_build_object(k, (nb ->> k)::numeric - g);
  end loop;
  d := d || jsonb_build_object('car', ncar);

  for k in select key from jsonb_each(nach) where not (oach ? key) order by key loop
    if added < floor((nb ->> 'ach')::numeric) then oach := oach || jsonb_build_object(k, nach -> k); added := added + 1; end if;
  end loop;
  d := d || jsonb_build_object('ach', oach); nb := nb || jsonb_build_object('ach', (nb ->> 'ach')::numeric - added);

  newItems := (select count(*) from jsonb_object_keys(nbt) x where not (ob ? x));
  spend := 100 * newItems + coalesce((select sum(coalesce((meter_price ->> x)::numeric, 250)) from jsonb_object_keys(nm) x where not (om ? x)), 0);
  o := public.hh_n(old, 'coins');
  if jsonb_typeof(old -> 'coins') is distinct from 'number' then o := 150 + 40 * (public.hh_level(public.hh_n(old, 'xp')) - 1); end if;
  if o + (nb ->> 'coins')::numeric < spend then
    nbt := '{}'; nm := '{}'; spend := 0;
  end if;
  d := d || jsonb_build_object('bought', ob || nbt, 'meters', om || nm);
  n := least(case when jsonb_typeof(nw -> 'coins') = 'number' then public.hh_n(nw, 'coins') else o - spend end, o + (nb ->> 'coins')::numeric - spend);
  if jsonb_typeof(nw -> 'coins') = 'number' or jsonb_typeof(old -> 'coins') = 'number' then d := d || jsonb_build_object('coins', floor(greatest(0, n))); end if;
  nb := nb || jsonb_build_object('coins', (nb ->> 'coins')::numeric - greatest(0, n + spend - o));
  return jsonb_build_object('data', d, 'bank', nb);
end $$;

-- ---------- 1 + 3. saving: no import, no banned players ----------
create or replace function public.hh_save(p jsonb) returns jsonb
language plpgsql security definer set search_path = public, pg_temp as $$
declare uid uuid := auth.uid(); r public.saves; res jsonb; d jsonb;
begin
  if uid is null then raise exception 'not signed in' using errcode = '28000'; end if;
  if exists (select 1 from public.hh_banned b where b.user_id = uid) then
    delete from public.leaderboard where user_id = uid;
    raise exception 'this account is banned for cheating' using errcode = '42501';
  end if;
  if p is null or jsonb_typeof(p) <> 'object' or octet_length(p::text) > 200000 then raise exception 'bad save' using errcode = '22023'; end if;
  select * into r from public.saves where user_id = uid for update;
  if found then
    res := public.hh_check(r.data, p, r.bank, extract(epoch from now() - coalesce(r.checked_at, r.updated_at)));
    d := res -> 'data';
    update public.saves set data = d, bank = res -> 'bank', checked_at = now(), updated_at = now() where user_id = uid
      returning data into d;   -- as stored (a banned name is taken out)
  else
    -- every new save starts from nothing, with a small starting allowance
    res := public.hh_check('{}'::jsonb, p, '{"xp":1500,"coins":1500,"wins":3,"cups":1,"greens":30,"dunks":30,"ach":10}'::jsonb, 0);
    d := res -> 'data';
    insert into public.saves (user_id, data, bank, checked_at, updated_at) values (uid, d, res -> 'bank', now(), now())
      returning data into d;
  end if;
  perform public.hh_board(uid, d);
  return d;
end $$;

create or replace function public.hh_merge_guest(code text) returns jsonb
language plpgsql security definer set search_path = public, pg_temp as $$
declare uid uuid := auth.uid(); gid uuid; g public.saves; a public.saves; d jsonb;
begin
  if uid is null or coalesce((auth.jwt() ->> 'is_anonymous')::boolean, false) then raise exception 'accounts only' using errcode = '42501'; end if;
  if exists (select 1 from public.hh_banned b where b.user_id = uid) then raise exception 'this account is banned for cheating' using errcode = '42501'; end if;
  delete from public.save_handoff h where h.code = hh_merge_guest.code and h.made_at > now() - interval '10 minutes' returning h.guest_id into gid;
  if gid is null or gid = uid or exists (select 1 from public.hh_banned b where b.user_id = gid) then return (select data from public.saves where user_id = uid); end if;
  select * into g from public.saves where user_id = gid for update;
  select * into a from public.saves where user_id = uid for update;
  if g.user_id is null then return a.data; end if;
  if a.user_id is null then
    d := g.data;
    insert into public.saves (user_id, data, bank, checked_at, updated_at) values (uid, d, g.bank, g.checked_at, now());
  else
    d := public.hh_merge(a.data, g.data);
    update public.saves set data = d, updated_at = now() where user_id = uid;
  end if;
  delete from public.saves where user_id = gid;
  delete from public.leaderboard where user_id = gid;
  perform public.hh_board(uid, d);
  return d;
end $$;

-- ---------- 5. ban by name: every account using it is banned, wiped, and the name is blocked ----------
create or replace function public.hh_ban(n text, why text default 'cheating') returns int
language plpgsql security definer set search_path = public, pg_temp as $$
declare c int;
begin
  insert into public.hh_banned (user_id, name, why)
    select distinct id, n, why from (
      select user_id id from public.saves where lower(data ->> 'username') = lower(n)
      union select user_id from public.leaderboard where lower(username) = lower(n)
      union select id from auth.users where lower(raw_user_meta_data ->> 'username') = lower(n)) x
    on conflict (user_id) do nothing;
  get diagnostics c = row_count;
  delete from public.saves s using public.hh_banned b where s.user_id = b.user_id;
  delete from public.leaderboard l using public.hh_banned b where l.user_id = b.user_id;
  insert into public.hh_banned_names (name) values (lower(n)) on conflict do nothing;   -- nobody can take the name again
  if to_regprocedure('public.hh_name_verdict(text, boolean, text)') is not null then   -- and the name check (username-moderation.sql) turns it down too
    execute 'select public.hh_name_verdict($1, false, $2)' using n, left('banned: ' || coalesce(why, ''), 200);
  end if;
  return c;
end $$;

revoke execute on function public.hh_check(jsonb, jsonb, jsonb, numeric), public.hh_ban(text, text), public.hh_saves_banned_name() from public, anon, authenticated;
revoke execute on function public.hh_save(jsonb), public.hh_merge_guest(text) from public, anon;
grant execute on function public.hh_save(jsonb), public.hh_merge_guest(text) to authenticated;

-- ---------- 4. remove easy_hk ----------
select public.hh_ban('easy_hk', 'reached level 100 through the old-save import');

-- ---------- others to look over: new accounts (made after 2026-12-07) at level 25+ ----------
-- (level 25 is about 17,000 XP: a lot for a few days, but not impossible. Ban one with: select public.hh_ban('name');)
select coalesce(s.data ->> 'username', '') as name, public.hh_level(public.hh_n(s.data, 'xp')) as level, floor(public.hh_n(s.data, 'xp')) as xp,
       round(extract(epoch from now() - u.created_at) / 3600) as account_age_hours, u.is_anonymous as guest,
       (select count(*) from public.hh_banned) as banned_total
from public.saves s join auth.users u on u.id = s.user_id
where u.created_at > '2026-12-07' and public.hh_level(public.hh_n(s.data, 'xp')) >= 25
order by xp desc limit 50;
