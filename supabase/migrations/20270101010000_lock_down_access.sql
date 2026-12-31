-- Access lockdown. Every visitor now has an auth identity (guests sign in
-- anonymously) and can only reach rooms they belong to. Rooms are entered
-- through join_room / claim_seat, which require the room code.

create schema if not exists private;
revoke all on schema private from public;
grant usage on schema private to authenticated;

create table if not exists public.room_members (
  room_id uuid not null references public.game_rooms(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  joined_at timestamptz not null default now(),
  primary key (room_id, user_id)
);
create index if not exists room_members_user_idx on public.room_members (user_id);
alter table public.room_members enable row level security; -- no policies: functions only
revoke all on public.room_members from anon, authenticated;

insert into public.room_members (room_id, user_id)
select r.id, u.id
from public.game_rooms r
join auth.users u on u.id in (r.host_user_id, r.joiner_user_id)
on conflict do nothing;

-- Failed code guesses, for rate limiting.
create table if not exists private.code_misses (
  user_id uuid not null,
  at timestamptz not null default now()
);
create index if not exists code_misses_idx on private.code_misses (user_id, at);

-- ---- Helpers -----------------------------------------------------------

create or replace function private.is_member(rid uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.room_members m
                 where m.room_id = rid and m.user_id = (select auth.uid()));
$$;

create or replace function private.is_connected(other uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.friendships f
    where (f.requester_id = (select auth.uid()) and f.addressee_id = other)
       or (f.addressee_id = (select auth.uid()) and f.requester_id = other));
$$;

create or replace function private.is_friend(other uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.friendships f
    where f.status = 'accepted'
      and ((f.requester_id = (select auth.uid()) and f.addressee_id = other)
        or (f.addressee_id = (select auth.uid()) and f.requester_id = other)));
$$;

create or replace function private.shares_room(other uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.room_members a
    join public.room_members b on b.room_id = a.room_id
    where a.user_id = (select auth.uid()) and b.user_id = other);
$$;

create or replace function private.is_friend_personal_room(rid uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.game_rooms r
    where r.id = rid and r.status = 'personal' and private.is_friend(r.host_user_id));
$$;

create or replace function private.is_permanent(uid uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from auth.users u
                 where u.id = uid and not coalesce(u.is_anonymous, false));
$$;

create or replace function private.too_many_misses() returns boolean
language sql stable security definer set search_path = '' as $$
  select count(*) >= 20 from private.code_misses
  where user_id = (select auth.uid()) and at > now() - interval '10 minutes';
$$;

-- ---- Triggers ----------------------------------------------------------

-- Ownership columns and codes can only be changed by the functions below.
create or replace function private.guard_room() returns trigger
language plpgsql set search_path = '' as $$
begin
  if current_user not in ('authenticated', 'anon') then return new; end if;
  if tg_op = 'INSERT' then
    new.joiner_user_id := null;
    return new;
  end if;
  new.id := old.id;
  new.room_code := old.room_code;
  new.host_user_id := old.host_user_id;
  new.joiner_user_id := old.joiner_user_id;
  if (old.status = 'personal') <> (new.status = 'personal') then
    new.status := old.status;
  end if;
  return new;
end $$;
drop trigger if exists guard_room on public.game_rooms;
create trigger guard_room before insert or update on public.game_rooms
  for each row execute function private.guard_room();

create or replace function private.add_host_member() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if new.host_user_id is not null then
    insert into public.room_members (room_id, user_id)
    values (new.id, new.host_user_id) on conflict do nothing;
  end if;
  return null;
end $$;
drop trigger if exists add_host_member on public.game_rooms;
create trigger add_host_member after insert on public.game_rooms
  for each row execute function private.add_host_member();

-- ---- Entry points ------------------------------------------------------

-- Take the open second seat. A full room only reveals the two names, so
-- the caller can say which player they are.
create or replace function public.join_room(p_code text, p_name text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
  r public.game_rooms;
begin
  if uid is null then return jsonb_build_object('result', 'no_session'); end if;
  if private.too_many_misses() then return jsonb_build_object('result', 'slow_down'); end if;
  if coalesce(btrim(p_name), '') = '' then return jsonb_build_object('result', 'bad_name'); end if;

  update public.game_rooms
     set player2_name = left(btrim(p_name), 40), status = 'customizing',
         player1_ready = false, player2_ready = false, joiner_user_id = uid
   where room_code = upper(btrim(p_code)) and status <> 'personal' and player2_name is null
   returning * into r;
  if found then
    insert into public.room_members (room_id, user_id) values (r.id, uid) on conflict do nothing;
    return jsonb_build_object('result', 'joined', 'room', to_jsonb(r));
  end if;

  select * into r from public.game_rooms
   where room_code = upper(btrim(p_code)) and status <> 'personal';
  if not found then
    delete from private.code_misses where at < now() - interval '1 hour';
    insert into private.code_misses (user_id) values (uid);
    return jsonb_build_object('result', 'not_found');
  end if;
  return jsonb_build_object('result', 'full',
    'is_host', r.host_user_id is not distinct from uid,
    'room', jsonb_build_object('id', r.id, 'room_code', r.room_code,
      'player1_name', r.player1_name, 'player2_name', r.player2_name));
end $$;

-- Return to a seat, for example on another device or after signing in. A
-- seat held by a registered account can only be reclaimed by that account.
create or replace function public.claim_seat(p_code text, p_player integer) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
  r public.game_rooms;
  holder uuid;
begin
  if uid is null then return jsonb_build_object('result', 'no_session'); end if;
  if p_player is null or p_player not in (1, 2) then
    return jsonb_build_object('result', 'not_found');
  end if;
  if private.too_many_misses() then return jsonb_build_object('result', 'slow_down'); end if;

  select * into r from public.game_rooms
   where room_code = upper(btrim(p_code)) and status <> 'personal'
     and (p_player = 1 or player2_name is not null)
   for update;
  if not found then
    delete from private.code_misses where at < now() - interval '1 hour';
    insert into private.code_misses (user_id) values (uid);
    return jsonb_build_object('result', 'not_found');
  end if;

  holder := case p_player when 1 then r.host_user_id else r.joiner_user_id end;
  if holder is distinct from uid then
    if private.is_permanent(holder) then
      return jsonb_build_object('result', 'seat_taken');
    end if;
    if p_player = 1 then
      update public.game_rooms set host_user_id = uid where id = r.id returning * into r;
    else
      update public.game_rooms set joiner_user_id = uid where id = r.id returning * into r;
    end if;
  end if;
  insert into public.room_members (room_id, user_id) values (r.id, uid) on conflict do nothing;
  return jsonb_build_object('result', 'joined', 'room', to_jsonb(r));
end $$;

create or replace function public.find_friend_code(p_code text) returns uuid
language plpgsql security definer set search_path = '' as $$
declare target uuid;
begin
  if not private.is_permanent(auth.uid()) or private.too_many_misses() then return null; end if;
  select user_id into target from public.user_profiles
   where friend_code = upper(btrim(p_code));
  if target is null then
    insert into private.code_misses (user_id) values (auth.uid());
  end if;
  return target;
end $$;

-- Move one stored item from my personal room to a friend's.
create or replace function public.send_furniture_gift(p_item uuid, p_friend uuid, p_note text)
returns boolean language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
  dest uuid;
  item text;
  note text := left(btrim(coalesce(p_note, '')), 200);
begin
  if uid is null or not private.is_friend(p_friend) then return false; end if;
  select id into dest from public.game_rooms
   where host_user_id = p_friend and status = 'personal' limit 1;
  if dest is null then return false; end if;

  delete from public.room_furniture f using public.game_rooms r
   where f.id = p_item and not f.placed and r.id = f.room_id
     and r.host_user_id = uid and r.status = 'personal'
   returning f.item_id into item;
  if item is null then return false; end if;

  insert into public.room_furniture (room_id, player_number, item_id, x, y, placed, rotation)
  values (dest, 1, item, 50, 50, false, 0);
  insert into public.room_treasures (room_id, player_number, gift_type, x, y, opened)
  values (dest, 1, '🎁', 30 + random() * 40, 30 + random() * 40, false);
  insert into public.friend_gifts (from_user, to_user, gift_emoji, message)
  values (uid, p_friend, '📦', case when note = '' then item else item || '|' || note end);
  return true;
end $$;

revoke execute on all functions in schema private from public, anon;
grant execute on all functions in schema private to authenticated;
revoke execute on function public.join_room(text, text), public.claim_seat(text, integer),
  public.find_friend_code(text), public.send_furniture_gift(uuid, uuid, text) from public, anon;
grant execute on function public.join_room(text, text), public.claim_seat(text, integer),
  public.find_friend_code(text), public.send_furniture_gift(uuid, uuid, text) to authenticated;

-- ---- Policies ----------------------------------------------------------

do $$
declare p record;
begin
  for p in select tablename, policyname from pg_policies
    where schemaname = 'public' and tablename in ('game_rooms','answers','challenge_answers',
      'game_history','room_achievements','room_treasures','room_furniture','spectators',
      'friendships','friend_gifts','user_profiles')
  loop
    execute format('drop policy %I on public.%I', p.policyname, p.tablename);
  end loop;
end $$;

create policy rooms_select on public.game_rooms for select to authenticated using (
  host_user_id = (select auth.uid()) or private.is_member(id)
  or (status = 'personal' and private.is_connected(host_user_id)));
create policy rooms_insert on public.game_rooms for insert to authenticated
  with check (host_user_id = (select auth.uid()));
create policy rooms_update on public.game_rooms for update to authenticated
  using (private.is_member(id)) with check (private.is_member(id));
create policy rooms_delete on public.game_rooms for delete to authenticated
  using (host_user_id = (select auth.uid()));

create policy members_all on public.answers for all to authenticated
  using (private.is_member(room_id)) with check (private.is_member(room_id));
create policy members_all on public.challenge_answers for all to authenticated
  using (private.is_member(room_id)) with check (private.is_member(room_id));
create policy members_all on public.game_history for all to authenticated
  using (private.is_member(room_id)) with check (private.is_member(room_id));
create policy members_all on public.room_achievements for all to authenticated
  using (private.is_member(room_id)) with check (private.is_member(room_id));
create policy members_all on public.room_treasures for all to authenticated
  using (private.is_member(room_id)) with check (private.is_member(room_id));
create policy members_all on public.room_furniture for all to authenticated
  using (private.is_member(room_id)) with check (private.is_member(room_id));
create policy friends_view on public.room_furniture for select to authenticated
  using (private.is_friend_personal_room(room_id));
-- spectators: unused by the app, so no policy (no access).

create policy friendships_select on public.friendships for select to authenticated
  using ((select auth.uid()) in (requester_id, addressee_id));
create policy friendships_insert on public.friendships for insert to authenticated
  with check (requester_id = (select auth.uid()) and addressee_id <> requester_id
    and status = 'pending' and private.is_permanent(requester_id));
create policy friendships_accept on public.friendships for update to authenticated
  using (addressee_id = (select auth.uid())) with check (addressee_id = (select auth.uid()));
create policy friendships_delete on public.friendships for delete to authenticated
  using ((select auth.uid()) in (requester_id, addressee_id));
revoke update on public.friendships from anon, authenticated;
grant update (status, accepted_at) on public.friendships to authenticated;

create policy gifts_select on public.friend_gifts for select to authenticated
  using ((select auth.uid()) in (from_user, to_user));
create policy gifts_insert on public.friend_gifts for insert to authenticated
  with check (from_user = (select auth.uid()) and private.is_friend(to_user));
create policy gifts_mark_seen on public.friend_gifts for update to authenticated
  using (to_user = (select auth.uid())) with check (to_user = (select auth.uid()));
revoke update on public.friend_gifts from anon, authenticated;
grant update (seen) on public.friend_gifts to authenticated;

create policy profiles_select on public.user_profiles for select to authenticated using (
  user_id = (select auth.uid()) or private.is_connected(user_id) or private.shares_room(user_id));
create policy profiles_insert on public.user_profiles for insert to authenticated
  with check (user_id = (select auth.uid()));
create policy profiles_update on public.user_profiles for update to authenticated
  using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));
