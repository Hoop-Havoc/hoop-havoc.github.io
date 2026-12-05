-- Hoop Havoc leaderboard. Paste into Supabase → SQL Editor → New query → Run (once).
-- Anyone can read the board; signed-in players can only create or update their own row.
create table if not exists public.leaderboard (
  user_id    uuid primary key default auth.uid() references auth.users (id) on delete cascade,
  username   text not null check (char_length(username) between 1 and 20),
  level      int  not null default 1 check (level between 1 and 100),
  xp         bigint not null default 0 check (xp >= 0),
  wins       int  not null default 0 check (wins >= 0),
  cups       int  not null default 0 check (cups >= 0),
  greens     int  not null default 0 check (greens >= 0),
  dunks      int  not null default 0 check (dunks >= 0),
  updated_at timestamptz not null default now()
);

alter table public.leaderboard enable row level security;

drop policy if exists "leaderboard is public" on public.leaderboard;
create policy "leaderboard is public" on public.leaderboard for select using (true);

drop policy if exists "add your own row" on public.leaderboard;
create policy "add your own row" on public.leaderboard for insert to authenticated with check (auth.uid() = user_id);

drop policy if exists "update your own row" on public.leaderboard;
create policy "update your own row" on public.leaderboard for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);

grant select on public.leaderboard to anon, authenticated;
grant insert, update on public.leaderboard to authenticated;

create index if not exists leaderboard_xp     on public.leaderboard (xp desc);
create index if not exists leaderboard_wins   on public.leaderboard (wins desc);
create index if not exists leaderboard_cups   on public.leaderboard (cups desc);
create index if not exists leaderboard_greens on public.leaderboard (greens desc);
create index if not exists leaderboard_dunks  on public.leaderboard (dunks desc);
