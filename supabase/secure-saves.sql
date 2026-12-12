-- Hoop Havoc v192: saves live on the server, and the server checks them.
-- Open https://supabase.com/dashboard/project/sylhrqjtktxifjkptvdm/sql/new (the game's project), paste, Run. Safe to run again.
-- If you run this again, run username-moderation.sql and then anti-cheat.sql after it (they replace parts of this file;
-- anti-cheat.sql ends the old-save import and adds the daily XP ceiling and bans).
--
-- Players can no longer write the saves or leaderboard tables directly. The game calls
--   hh_load()                 your save
--   hh_save(p)                store your save; XP, coins, wins, cups, greens, dunks and trophies can only go up
--                             as fast as a very good player could earn them, and new shop items must be paid for
--   hh_handoff()              (guest) a one-time code that hands this guest's progress to an account
--   hh_merge_guest(code)      (account) merge that guest's progress into the account, then retire the guest
-- and the leaderboard row is written by the server from the checked save.

-- stop straight away if this isn't the game's database (wrong project, or a preview branch)
do $$ begin
  if to_regclass('public.leaderboard') is null then
    raise exception 'WRONG PROJECT: this database has no leaderboard table. In the Supabase top bar pick the project whose URL has sylhrqjtktxifjkptvdm (and the main branch), then run this again. Tables here: %',
      (select coalesce(string_agg(table_schema || '.' || table_name, ', '), 'none') from information_schema.tables where table_schema not in ('pg_catalog', 'information_schema') and table_schema not like 'pg_%' and table_schema in ('public', 'api'));
  end if;
end $$;

-- ---------- tables ----------
create table if not exists public.saves (
  user_id    uuid primary key references auth.users (id) on delete cascade,
  data       jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);
alter table public.saves add column if not exists checked_at timestamptz;
alter table public.saves add column if not exists bank jsonb not null default '{}'::jsonb;
alter table public.saves enable row level security;
revoke all on public.saves from anon, authenticated;

-- the leaderboard stays readable by everyone, but only the server writes it now
revoke insert, update, delete on public.leaderboard from anon, authenticated;
grant select on public.leaderboard to anon, authenticated;

-- players who existed before this ran may bring their old on-device save across once
-- very old cloud saves get the same one-time resets the game used to apply when it loaded them
update public.saves set data = data || '{"xp":0,"lvReset1":true}'::jsonb where not coalesce((data ->> 'lvReset1')::boolean, false);
update public.saves set data = (data - 'style' - 'outfit' - 'kits') || '{"cosReset1":true}'::jsonb where not coalesce((data ->> 'cosReset1')::boolean, false);

create table if not exists public.hh_config (k text primary key, v text not null);
insert into public.hh_config (k, v) values ('import_before', now()::text) on conflict (k) do nothing;
-- and for two weeks anyone's first save may bring an old on-device save across (players who haven't opened the game since before guest sign-ins)
insert into public.hh_config (k, v) values ('import_until', (now() + interval '14 days')::text) on conflict (k) do nothing;
alter table public.hh_config enable row level security;
revoke all on public.hh_config from anon, authenticated;

create table if not exists public.save_handoff (
  code     text primary key,
  guest_id uuid not null references auth.users (id) on delete cascade,
  made_at  timestamptz not null default now()
);
alter table public.save_handoff enable row level security;
revoke all on public.save_handoff from anon, authenticated;

-- ---------- helpers ----------
create or replace function public.hh_n(j jsonb, k text) returns numeric
language sql immutable as $$
  select case when jsonb_typeof(j -> k) = 'number' and (j ->> k)::numeric >= 0 then least((j ->> k)::numeric, 1e12) else 0 end
$$;

create or replace function public.hh_obj(j jsonb, k text) returns jsonb
language sql immutable as $$
  select case when jsonb_typeof(j -> k) = 'object' then j -> k else '{}'::jsonb end
$$;

create or replace function public.hh_level(p_xp numeric) returns int
language plpgsql immutable as $$
declare l int := 1; need numeric := 100; x numeric := coalesce(p_xp, 0);
begin
  while x >= need and l < 100 loop x := x - need; l := l + 1; need := least(100 + 50 * (l - 1), 2000); end loop;
  return l;
end $$;

-- the checked save becomes the player's leaderboard row
-- (username-moderation.sql replaces this with a version that also blocks offensive names: if you run this file again, run that one after it)
create or replace function public.hh_board(p_uid uuid, d jsonb) returns void
language plpgsql security definer set search_path = public, pg_temp as $$
declare nm text := coalesce(d ->> 'username', ''); car jsonb := public.hh_obj(d, 'car');
begin
  -- only players with a real username (3 to 16 letters, numbers or underscores, not "Player") and some progress are on the board
  if public.hh_n(d, 'xp') <= 0 or nm !~ '^[A-Za-z0-9_]{3,16}$' or lower(nm) in ('player', 'guest') then
    delete from public.leaderboard where user_id = p_uid; return;
  end if;
  insert into public.leaderboard (user_id, username, level, xp, wins, cups, greens, dunks, updated_at)
  values (p_uid, nm, public.hh_level(public.hh_n(d, 'xp')), floor(public.hh_n(d, 'xp')),
          floor(public.hh_n(car, 'wins')), floor(public.hh_n(car, 'cups')), floor(public.hh_n(car, 'greens')), floor(public.hh_n(car, 'dunks')), now())
  on conflict (user_id) do update set username = excluded.username, level = excluded.level, xp = excluded.xp, wins = excluded.wins,
    cups = excluded.cups, greens = excluded.greens, dunks = excluded.dunks, updated_at = now();
end $$;

-- rows already on the board without a real username come off it, and so do rows the server hasn't checked yet
-- (guests from before this change; they come back, checked, the next time they open the game)
delete from public.leaderboard l where not exists (select 1 from public.saves s where s.user_id = l.user_id);
delete from public.leaderboard where username !~ '^[A-Za-z0-9_]{3,16}$' or lower(username) in ('player', 'guest');

-- old = what the server has, nw = what the game sent, bank = earning allowance left, secs = seconds since the last save.
-- Each capped value refills its allowance at a fixed rate up to a ceiling, so nobody can earn faster than a very good player.
create or replace function public.hh_check(old jsonb, nw jsonb, bank jsonb, secs numeric) returns jsonb
language plpgsql immutable as $$
declare
  -- key, per second, ceiling
  caps constant jsonb := '{"xp":[7,5000],"coins":[10,8000],"wins":[0.025,6],"cups":[0.0056,2],"greens":[0.1,60],"dunks":[0.1,60],"ach":[0.05,15]}';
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
    avail := least(greatest((caps -> k ->> 1)::numeric, o), o + (caps -> k ->> 0)::numeric * secs);   -- a bank above the ceiling only comes from a one-time import
    nb := nb || jsonb_build_object(k, avail);
  end loop;

  -- XP never goes down and can only rise by what the allowance holds
  o := public.hh_n(old, 'xp'); n := greatest(o, public.hh_n(nw, 'xp')); g := least(n - o, (nb ->> 'xp')::numeric);
  d := d || jsonb_build_object('xp', floor(o + g)); nb := nb || jsonb_build_object('xp', (nb ->> 'xp')::numeric - g);

  -- leaderboard career stats: same rule; other career numbers are the game's own
  foreach k in array array['wins', 'cups', 'greens', 'dunks'] loop
    o := public.hh_n(ocar, k); n := greatest(o, public.hh_n(ncar, k)); g := least(n - o, floor((nb ->> k)::numeric));
    ncar := ncar || jsonb_build_object(k, o + g); nb := nb || jsonb_build_object(k, (nb ->> k)::numeric - g);
  end loop;
  d := d || jsonb_build_object('car', ncar);

  -- trophies are never lost; a few new ones at a time
  for k in select key from jsonb_each(nach) where not (oach ? key) order by key loop
    if added < floor((nb ->> 'ach')::numeric) then oach := oach || jsonb_build_object(k, nach -> k); added := added + 1; end if;
  end loop;
  d := d || jsonb_build_object('ach', oach); nb := nb || jsonb_build_object('ach', (nb ->> 'ach')::numeric - added);

  -- shop: bought things stay bought; new ones cost at least 100 coins each (meters 250) unless the game marks them free
  newItems := (select count(*) from jsonb_object_keys(nbt) x where not (ob ? x));
  spend := 100 * newItems + coalesce((select sum(coalesce((meter_price ->> x)::numeric, 250)) from jsonb_object_keys(nm) x where not (om ? x)), 0);
  o := public.hh_n(old, 'coins');
  if jsonb_typeof(old -> 'coins') is distinct from 'number' then o := 150 + 40 * (public.hh_level(public.hh_n(old, 'xp')) - 1); end if;
  if o + (nb ->> 'coins')::numeric < spend then   -- can't afford them: keep the old shelf
    nbt := '{}'; nm := '{}'; spend := 0;
  end if;
  d := d || jsonb_build_object('bought', ob || nbt, 'meters', om || nm);
  n := least(case when jsonb_typeof(nw -> 'coins') = 'number' then public.hh_n(nw, 'coins') else o - spend end, o + (nb ->> 'coins')::numeric - spend);
  if jsonb_typeof(nw -> 'coins') = 'number' or jsonb_typeof(old -> 'coins') = 'number' then d := d || jsonb_build_object('coins', floor(greatest(0, n))); end if;
  nb := nb || jsonb_build_object('coins', (nb ->> 'coins')::numeric - greatest(0, n + spend - o));
  return jsonb_build_object('data', d, 'bank', nb);
end $$;

-- merge two checked saves (account a, guest b) the way the game always has: the bigger of each, never the sum
create or replace function public.hh_merge(a jsonb, b jsonb) returns jsonb
language plpgsql immutable as $$
declare base jsonb; o jsonb; k text; v jsonb; c jsonb;
begin
  if public.hh_n(a, 'xp') >= public.hh_n(b, 'xp') then base := a; o := b; else base := b; o := a; end if;
  base := base || jsonb_build_object('xp', greatest(public.hh_n(a, 'xp'), public.hh_n(b, 'xp')));
  base := base || jsonb_build_object('ach', public.hh_obj(o, 'ach') || public.hh_obj(base, 'ach'));
  foreach k in array array['car', 'best'] loop
    c := public.hh_obj(base, k);
    for v in select jsonb_build_object('k', key, 'v', value) from jsonb_each(public.hh_obj(o, k)) loop
      if jsonb_typeof(v -> 'v') = 'number' then c := c || jsonb_build_object(v ->> 'k', greatest(public.hh_n(c, v ->> 'k'), (v ->> 'v')::numeric));
      elsif not (c ? (v ->> 'k')) then c := c || jsonb_build_object(v ->> 'k', v -> 'v'); end if;
    end loop;
    base := base || jsonb_build_object(k, c);
  end loop;
  foreach k in array array['maps', 'dunks'] loop
    base := base || jsonb_build_object(k, coalesce((select jsonb_agg(distinct x) from (
      select jsonb_array_elements(case when jsonb_typeof(a -> k) = 'array' then a -> k else '[]' end) x
      union all select jsonb_array_elements(case when jsonb_typeof(b -> k) = 'array' then b -> k else '[]' end)) s), '[]'));
  end loop;
  if public.hh_n(a, 'gauntBest') + public.hh_n(b, 'gauntBest') > 0 then base := base || jsonb_build_object('gauntBest', greatest(public.hh_n(a, 'gauntBest'), public.hh_n(b, 'gauntBest'))); end if;
  if jsonb_typeof(a -> 'coins') = 'number' or jsonb_typeof(b -> 'coins') = 'number' then base := base || jsonb_build_object('coins', greatest(public.hh_n(a, 'coins'), public.hh_n(b, 'coins'))); end if;
  base := base || jsonb_build_object('bought', public.hh_obj(o, 'bought') || public.hh_obj(base, 'bought'), 'meters', public.hh_obj(o, 'meters') || public.hh_obj(base, 'meters'));
  if coalesce(a ->> 'username', '') <> '' then base := base || jsonb_build_object('username', a -> 'username'); end if;   -- the account keeps its own name
  return base;
end $$;

-- ---------- what the game calls ----------
create or replace function public.hh_load() returns jsonb
language sql stable security definer set search_path = public, pg_temp as $$
  select data from public.saves where user_id = auth.uid()
$$;

create or replace function public.hh_save(p jsonb) returns jsonb
language plpgsql security definer set search_path = public, pg_temp as $$
declare uid uuid := auth.uid(); r public.saves; made timestamptz; cut timestamptz; till timestamptz; res jsonb; d jsonb;
begin
  if uid is null then raise exception 'not signed in' using errcode = '28000'; end if;
  if p is null or jsonb_typeof(p) <> 'object' or octet_length(p::text) > 200000 then raise exception 'bad save' using errcode = '22023'; end if;
  select * into r from public.saves where user_id = uid for update;
  if found then
    res := public.hh_check(r.data, p, r.bank, extract(epoch from now() - coalesce(r.checked_at, r.updated_at)));
    d := res -> 'data';
    update public.saves set data = d, bank = res -> 'bank', checked_at = now(), updated_at = now() where user_id = uid;
  else
    select created_at into made from auth.users where id = uid;
    select v::timestamptz into cut from public.hh_config where k = 'import_before';
    select v::timestamptz into till from public.hh_config where k = 'import_until';
    if made < cut or now() < till then
      -- a player from before the server checks: their old on-device save comes across once, within what level 100 allows
      res := public.hh_check('{}'::jsonb, p, '{"xp":161000,"coins":400000,"wins":100000,"cups":20000,"greens":1000000,"dunks":1000000,"ach":100}'::jsonb, 0);
      res := jsonb_set(res, '{bank}', '{}'::jsonb);
    else
      -- a brand new player starts from nothing, with a small starting allowance
      res := public.hh_check('{}'::jsonb, p, '{"xp":1500,"coins":1500,"wins":3,"cups":1,"greens":30,"dunks":30,"ach":10}'::jsonb, 0);
    end if;
    d := res -> 'data';
    insert into public.saves (user_id, data, bank, checked_at, updated_at) values (uid, d, res -> 'bank', now(), now());
  end if;
  perform public.hh_board(uid, d);
  return d;
end $$;

create or replace function public.hh_handoff() returns text
language plpgsql security definer set search_path = public, pg_temp as $$
declare uid uuid := auth.uid(); c text := replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '');
begin
  if uid is null or not coalesce((auth.jwt() ->> 'is_anonymous')::boolean, false) then raise exception 'guests only' using errcode = '42501'; end if;
  delete from public.save_handoff where made_at < now() - interval '10 minutes' or guest_id = uid;
  insert into public.save_handoff (code, guest_id) values (c, uid);
  return c;
end $$;

create or replace function public.hh_merge_guest(code text) returns jsonb
language plpgsql security definer set search_path = public, pg_temp as $$
declare uid uuid := auth.uid(); gid uuid; g public.saves; a public.saves; d jsonb;
begin
  if uid is null or coalesce((auth.jwt() ->> 'is_anonymous')::boolean, false) then raise exception 'accounts only' using errcode = '42501'; end if;
  delete from public.save_handoff h where h.code = hh_merge_guest.code and h.made_at > now() - interval '10 minutes' returning h.guest_id into gid;
  if gid is null or gid = uid then return (select data from public.saves where user_id = uid); end if;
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

-- existing cloud saves were never checked: nothing past level 100 (160,950 XP), then rebuild the whole board from the saves
update public.saves set data = data || jsonb_build_object('xp', 160950) where public.hh_n(data, 'xp') > 160950;
delete from public.leaderboard;
do $$ declare r record; begin for r in select user_id, data from public.saves loop perform public.hh_board(r.user_id, r.data); end loop; end $$;

-- only the four game calls are open to players
revoke execute on function public.hh_n(jsonb, text), public.hh_obj(jsonb, text), public.hh_level(numeric), public.hh_board(uuid, jsonb),
  public.hh_check(jsonb, jsonb, jsonb, numeric), public.hh_merge(jsonb, jsonb) from public, anon, authenticated;
revoke execute on function public.hh_load(), public.hh_save(jsonb), public.hh_handoff(), public.hh_merge_guest(text) from public, anon;
grant execute on function public.hh_load(), public.hh_save(jsonb), public.hh_handoff(), public.hh_merge_guest(text) to authenticated;
