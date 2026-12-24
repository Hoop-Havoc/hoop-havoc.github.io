-- Hoop Havoc v198: usernames are checked on the server.
-- Run AFTER secure-saves.sql, and run anti-cheat.sql after this one. Open https://supabase.com/dashboard/project/sylhrqjtktxifjkptvdm/sql/new (the game's project), paste, Run. Safe to run again.
--
-- 1. A word list (hh_name_bad) blocks curses, slurs, sexual words and "admin"-style names, also when they're written
--    with leetspeak (f4g, sh1t), symbols or underscores between letters (f_u_c_k), repeated letters (fuuuck), look-alike
--    letters, or misspelled (fck, ngiga, nibba). The game uses the same list, so players are told straight away.
-- 2. Optional AI check: names the list lets through are sent once to Claude by the Edge Function hh-name, and a name it
--    turns down comes off the leaderboard and out of the player's save. Until that function is deployed, step 1 alone applies.
-- 3. A name that isn't allowed is never stored in a save, never on the leaderboard, and names already in use that
--    break the rules are removed now (those players are asked to pick a new one). The list of removed names shows at the end.

-- stop straight away if this isn't the game's database (wrong project, or a preview branch), or secure-saves.sql hasn't run
do $$ begin
  if to_regclass('public.leaderboard') is null or to_regclass('public.saves') is null or to_regprocedure('public.hh_n(jsonb, text)') is null then
    raise exception 'WRONG PROJECT or secure-saves.sql not run yet: pick the project whose URL has sylhrqjtktxifjkptvdm (main branch), run supabase/secure-saves.sql there first, then this.';
  end if;
end $$;

-- pg_net lets the database ask the AI about new names on its own (Supabase ships it; this just switches it on)
do $$ begin create extension if not exists pg_net; exception when others then raise notice 'pg_net not available: the game itself asks the AI instead'; end $$;

-- ---------- the word list ----------
-- the game has the same lists in index.html (nameBad); keep the two the same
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

-- ---------- AI check (optional): names the word list lets through are also judged by Claude ----------
-- The Edge Function hh-name (supabase/functions/hh-name) writes its verdicts here. Until it is deployed, only the word list applies.
create table if not exists public.name_checks (
  name     text primary key,          -- lower case
  ok       boolean,                   -- null while the AI hasn't answered
  why      text,
  asked_by uuid,
  asked_at timestamptz not null default now()
);
alter table public.name_checks enable row level security;
revoke all on public.name_checks from anon, authenticated;
insert into public.hh_config (k, v) values ('name_ai_url', 'https://sylhrqjtktxifjkptvdm.supabase.co/functions/v1/hh-name') on conflict (k) do nothing;
insert into public.hh_config (k, v) values ('name_secret', replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '')) on conflict (k) do nothing;

-- may this name be shown? (format, not reserved, not on the word list, not turned down by the AI)
create or replace function public.hh_name_ok(n text) returns boolean
language sql stable security definer set search_path = public, pg_temp as $$
  select coalesce(n, '') ~ '^[A-Za-z0-9_]{3,16}$' and lower(n) not in ('player', 'guest') and not public.hh_name_bad(n)
     and not exists (select 1 from public.name_checks c where c.name = lower(n) and c.ok = false)
$$;

-- ask the AI about a name it hasn't seen (once; again after an hour if it never answered). Needs pg_net; quietly does nothing without it.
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
  exception when others then null;   -- pg_net not switched on: the game's own call to hh-name still checks it
  end;
end $$;

-- the AI's answer (only the Edge Function calls this). A name it turns down comes off the board and out of every save and account that uses it.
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

-- a save can't keep a name that isn't allowed (the game then asks the player for a new one)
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

-- the leaderboard row, now with the name check (same as secure-saves.sql otherwise)
create or replace function public.hh_board(p_uid uuid, d jsonb) returns void
language plpgsql security definer set search_path = public, pg_temp as $$
declare nm text := coalesce(d ->> 'username', ''); car jsonb := public.hh_obj(d, 'car');
begin
  -- only players with an allowed username (3 to 16 letters, numbers or underscores, not "Player", nothing offensive) and some progress are on the board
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

-- ---------- clean up names already in use ----------
-- every save and account with a name that isn't allowed loses it, and so does its leaderboard row; the game asks those players for a new name
create temp table if not exists hh_removed (name text primary key);
truncate hh_removed;
do $$ declare r record; begin
  for r in select distinct data ->> 'username' n from public.saves where coalesce(data ->> 'username', '') <> ''
           union select distinct raw_user_meta_data ->> 'username' from auth.users where coalesce(raw_user_meta_data ->> 'username', '') <> ''
           union select username from public.leaderboard loop
    if public.hh_name_bad(r.n) then perform public.hh_name_strip(r.n); insert into hh_removed values (r.n) on conflict do nothing; end if;
  end loop;
end $$;
delete from public.leaderboard where not public.hh_name_ok(username);

revoke execute on function public.hh_name_bad(text), public.hh_name_ok(text), public.hh_name_ask(text, uuid), public.hh_name_verdict(text, boolean, text),
  public.hh_name_strip(text), public.hh_saves_name() from public, anon, authenticated;
grant execute on function public.hh_name_bad(text), public.hh_name_ok(text), public.hh_name_verdict(text, boolean, text) to service_role;
grant select, insert, update on public.name_checks to service_role;
grant select on public.hh_config to service_role;

-- the names that were taken away (empty if none were bad)
select name as "names removed" from hh_removed order by 1;
