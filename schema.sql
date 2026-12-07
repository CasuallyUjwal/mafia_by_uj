-- MAFIA online backend. Run in the Supabase SQL editor.
-- Enable Authentication > Providers > Anonymous sign-ins first (guest login).
-- Clients never write tables. Every change goes through the SECURITY DEFINER functions below.

create table rooms(
  code text primary key, host uuid not null, cfg jsonb not null default '{}',
  phase text not null default 'lobby' check (phase in ('lobby','night','day','voting','over')),
  round int not null default 0, phase_ends timestamptz, winner text, last_prot uuid,
  created_at timestamptz default now());
create table players(
  room_code text references rooms on delete cascade, uid uuid, name text not null,
  alive bool not null default true, connected bool not null default true,
  last_seen timestamptz default now(), primary key(room_code,uid));
create table secrets(
  room_code text, uid uuid, role text not null, primary key(room_code,uid),
  foreign key(room_code,uid) references players on delete cascade);
create table night_actions(room_code text, round int, uid uuid, target uuid, primary key(room_code,round,uid));
create table votes(room_code text, round int, uid uuid, target uuid, primary key(room_code,round,uid));
create table chat(id bigserial primary key, room_code text, channel text check (channel in ('day','mafia')),
  uid uuid, name text, body text, created_at timestamptz default now());
create table log(id bigserial primary key, room_code text, round int, kind text,
  data jsonb default '{}', created_at timestamptz default now());
create table private_results(room_code text, round int, uid uuid, target uuid, is_mafia bool, primary key(room_code,round,uid));

alter table rooms enable row level security;   alter table players enable row level security;
alter table secrets enable row level security; alter table night_actions enable row level security;
alter table votes enable row level security;   alter table chat enable row level security;
alter table log enable row level security;     alter table private_results enable row level security;

-- Clients get read access only, and only where a policy allows it.
revoke all on all tables in schema public from anon, authenticated;
grant select on rooms, players, secrets, chat, log, private_results to authenticated;
-- night_actions and votes: no grants and no policies, so nobody can read them directly.

create function is_member(c text) returns bool language sql security definer stable set search_path=public
as $$ select exists(select 1 from players where room_code=c and uid=auth.uid()) $$;
create function my_role(c text) returns text language sql security definer stable set search_path=public
as $$ select role from secrets where room_code=c and uid=auth.uid() $$;
create function room_over(c text) returns bool language sql security definer stable set search_path=public
as $$ select exists(select 1 from rooms where code=c and phase='over') $$;

create policy r_sel on rooms for select to authenticated using (is_member(code));
create policy p_sel on players for select to authenticated using (is_member(room_code));
create policy s_sel on secrets for select to authenticated
  using (uid=auth.uid() or (room_over(room_code) and is_member(room_code)));
create policy pr_sel on private_results for select to authenticated using (uid=auth.uid());
create policy l_sel on log for select to authenticated using (is_member(room_code));
create policy c_sel on chat for select to authenticated
  using (is_member(room_code) and (channel='day' or my_role(room_code)='mafia'));

alter publication supabase_realtime add table rooms, players, chat, log, private_results;

-- Mafia teammates, visible to Mafia only.
create function mafia_mates(c text) returns table(uid uuid, name text)
language sql security definer stable set search_path=public as $$
  select p.uid,p.name from secrets s join players p using(room_code,uid)
  where s.room_code=c and s.role='mafia' and my_role(c)='mafia' $$;

create function create_room(p_name text, p_cfg jsonb) returns text
language plpgsql security definer set search_path=public as $$
declare v_code text; a text:='ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
begin
  if auth.uid() is null then raise exception 'sign in first'; end if;
  loop
    v_code:=''; for i in 1..6 loop v_code:=v_code||substr(a,1+floor(random()*length(a))::int,1); end loop;
    exit when not exists(select 1 from rooms where rooms.code=v_code);
  end loop;
  insert into rooms(code,host,cfg) values(v_code,auth.uid(),coalesce(p_cfg,'{}'));
  insert into players(room_code,uid,name) values(v_code,auth.uid(),left(trim(p_name),16));
  return v_code;
end $$;

create function join_room(c text, p_name text) returns void
language plpgsql security definer set search_path=public as $$
declare r rooms; n int;
begin
  c:=upper(trim(c)); select * into r from rooms where code=c;
  if not found then raise exception 'room not found'; end if;
  if exists(select 1 from players where room_code=c and uid=auth.uid()) then   -- reconnect
    update players set connected=true,last_seen=now() where room_code=c and uid=auth.uid(); return;
  end if;
  if r.phase<>'lobby' then raise exception 'game already started'; end if;
  select count(*) into n from players where room_code=c;
  if n>=25 then raise exception 'room full'; end if;
  if exists(select 1 from players where room_code=c and lower(name)=lower(trim(p_name))) then raise exception 'name taken'; end if;
  insert into players(room_code,uid,name) values(c,auth.uid(),left(trim(p_name),16));
end $$;

create function update_cfg(c text, p_cfg jsonb) returns void
language plpgsql security definer set search_path=public as $$
begin
  update rooms set cfg=p_cfg where code=c and host=auth.uid() and phase='lobby';
end $$;

create function heartbeat(c text) returns void language sql security definer set search_path=public as
$$ update players set connected=true,last_seen=now() where room_code=c and uid=auth.uid() $$;

create function start_game(c text) returns void
language plpgsql security definer set search_path=public as $$
declare r rooms; n int; m int; roles text[]:='{}'; i int:=0; pl record;
begin
  select * into r from rooms where code=c for update;
  if r.host<>auth.uid() or r.phase<>'lobby' then raise exception 'not allowed'; end if;
  select count(*) into n from players where room_code=c;
  if n<5 then raise exception 'need at least 5 players'; end if;
  m:=greatest(1,n/4);
  for k in 1..m loop roles:=roles||'mafia'; end loop;
  if coalesce((r.cfg->>'det')::bool,true) then roles:=roles||'detective'; end if;
  if coalesce((r.cfg->>'doc')::bool,true) then roles:=roles||'doctor'; end if;
  if coalesce((r.cfg->>'jes')::bool,false) and n>=7 then roles:=roles||'jester'; end if;
  while array_length(roles,1)<n loop roles:=roles||'villager'; end loop;
  delete from secrets where room_code=c;
  for pl in select uid from players where room_code=c order by random() loop
    i:=i+1; insert into secrets values(c,pl.uid,roles[i]);
  end loop;
  update players set alive=true where room_code=c;
  update rooms set phase='night',round=1,winner=null,last_prot=null,
    phase_ends=now()+make_interval(secs=>coalesce((cfg->>'night')::int,60)) where code=c;
  insert into log(room_code,round,kind,data) values(c,1,'start',jsonb_build_object('players',n,'mafia',m));
  insert into log(room_code,round,kind) values(c,1,'night');
end $$;

create function submit_night(c text, t uuid) returns void
language plpgsql security definer set search_path=public as $$
declare r rooms; me text; trole text;
begin
  select * into r from rooms where code=c;
  if r.phase<>'night' then raise exception 'not night'; end if;
  if not exists(select 1 from players where room_code=c and uid=auth.uid() and alive) then raise exception 'not alive'; end if;
  me:=my_role(c);
  select role into trole from secrets where room_code=c and uid=t;
  if not exists(select 1 from players where room_code=c and uid=t and alive) then raise exception 'bad target'; end if;
  if me='mafia' and trole='mafia' then raise exception 'cannot target Mafia'; end if;
  if me='doctor' and t=r.last_prot then raise exception 'cannot protect same player twice in a row'; end if;
  if me='detective' then
    if t=auth.uid() then raise exception 'cannot investigate yourself'; end if;
    insert into private_results values(c,r.round,auth.uid(),t,trole='mafia')
      on conflict (room_code,round,uid) do nothing;
  elsif me not in ('mafia','doctor') then raise exception 'no night action'; end if;
  insert into night_actions values(c,r.round,auth.uid(),t) on conflict (room_code,round,uid) do nothing;
  perform tick(c);
end $$;

create function submit_vote(c text, t uuid) returns void   -- t null = skip
language plpgsql security definer set search_path=public as $$
declare r rooms;
begin
  select * into r from rooms where code=c;
  if r.phase<>'voting' then raise exception 'not voting phase'; end if;
  if not exists(select 1 from players where room_code=c and uid=auth.uid() and alive) then raise exception 'not alive'; end if;
  if t is not null and (t=auth.uid() or not exists(select 1 from players where room_code=c and uid=t and alive)) then raise exception 'bad target'; end if;
  insert into votes values(c,r.round,auth.uid(),t) on conflict (room_code,round,uid) do nothing;  -- one vote only
  perform tick(c);
end $$;

create function send_chat(c text, ch text, b text) returns void
language plpgsql security definer set search_path=public as $$
declare r rooms; nm text;
begin
  select * into r from rooms where code=c;
  select name into nm from players where room_code=c and uid=auth.uid() and alive;
  if nm is null or length(trim(b))=0 then raise exception 'not allowed'; end if;
  if ch='mafia' and (my_role(c)<>'mafia' or r.phase not in ('night','day','voting')) then raise exception 'not allowed'; end if;
  if ch='day' and r.phase not in ('day','voting') then raise exception 'not allowed'; end if;
  insert into chat(room_code,channel,uid,name,body) values(c,ch,auth.uid(),nm,left(b,300));
end $$;

create function check_win(c text) returns text
language plpgsql security definer set search_path=public as $$
declare a int; m int;
begin
  select count(*), count(*) filter (where s.role='mafia') into a,m
  from players p join secrets s using(room_code,uid) where p.room_code=c and p.alive;
  if m=0 then return 'village'; elsif m>=a-m then return 'mafia'; end if;
  return null;
end $$;

-- The only state machine. Safe for any member to call: it acts only when its own conditions are met.
create function tick(c text) returns void
language plpgsql security definer set search_path=public as $$
declare r rooms; need int; done int; v uuid; pr uuid; w text; top uuid; cnt int; tie bool; tallies jsonb; vrole text;
begin
  select * into r from rooms where code=c for update;
  if not found or r.phase in ('lobby','over') then return; end if;
  update players set connected=false where room_code=c and last_seen<now()-interval '30 seconds';
  if r.phase='night' then
    select count(*) into need from players p join secrets s using(room_code,uid)
      where p.room_code=c and p.alive and s.role in ('mafia','doctor','detective');
    select count(*) into done from night_actions where room_code=c and round=r.round;
    if done<need and now()<r.phase_ends then return; end if;
    select na.target into v from night_actions na join secrets s on s.room_code=na.room_code and s.uid=na.uid
      where na.room_code=c and na.round=r.round and s.role='mafia' and na.target is not null
      group by na.target order by count(*) desc, random() limit 1;
    select na.target into pr from night_actions na join secrets s on s.room_code=na.room_code and s.uid=na.uid
      where na.room_code=c and na.round=r.round and s.role='doctor';
    if v is null then insert into log(room_code,round,kind) values(c,r.round,'no_death');
    elsif v=pr then insert into log(room_code,round,kind) values(c,r.round,'saved');
    else
      update players set alive=false where room_code=c and uid=v;
      select role into vrole from secrets where room_code=c and uid=v;
      insert into log(room_code,round,kind,data) select c,r.round,'death',
        jsonb_build_object('uid',v,'name',name,'role',case when coalesce((r.cfg->>'reveal')::bool,true) then vrole end)
        from players where room_code=c and uid=v;
    end if;
    update rooms set last_prot=pr where code=c;
    w:=check_win(c);
    if w is not null then
      update rooms set phase='over',winner=w where code=c; insert into log(room_code,round,kind,data) values(c,r.round,'win',jsonb_build_object('winner',w));
    else
      update rooms set phase='day',phase_ends=now()+make_interval(secs=>coalesce((cfg->>'disc')::int,120)) where code=c;
      insert into log(room_code,round,kind) values(c,r.round,'day');
    end if;
  elsif r.phase='day' then
    if now()<r.phase_ends then return; end if;
    update rooms set phase='voting',phase_ends=now()+make_interval(secs=>coalesce((cfg->>'vote')::int,45)) where code=c;
    insert into log(room_code,round,kind) values(c,r.round,'voting');
  elsif r.phase='voting' then
    select count(*) into need from players where room_code=c and alive;
    select count(*) into done from votes where room_code=c and round=r.round;
    if done<need and now()<r.phase_ends then return; end if;
    -- Votes are revealed only now, after the phase closes.
    select coalesce(jsonb_agg(jsonb_build_object('by',p.name,'to',t.name)),'[]') into tallies
      from votes vt join players p on p.room_code=vt.room_code and p.uid=vt.uid
      left join players t on t.room_code=vt.room_code and t.uid=vt.target where vt.room_code=c and vt.round=r.round;
    select target,count(*) into top,cnt from votes where room_code=c and round=r.round and target is not null
      group by target order by count(*) desc limit 1;
    select (count(*)>1) into tie from (select count(*) n from votes where room_code=c and round=r.round and target is not null
      group by target) x where n=cnt;
    if top is null or tie then
      insert into log(room_code,round,kind,data) values(c,r.round,'tie',jsonb_build_object('votes',tallies));
    else
      update players set alive=false where room_code=c and uid=top;
      select role into vrole from secrets where room_code=c and uid=top;
      insert into log(room_code,round,kind,data) select c,r.round,'voted_out',
        jsonb_build_object('name',name,'role',case when coalesce((r.cfg->>'reveal')::bool,true) then vrole end,'votes',tallies)
        from players where room_code=c and uid=top;
      if vrole='jester' then w:='jester'; end if;
    end if;
    w:=coalesce(w,check_win(c));
    if w is not null then
      update rooms set phase='over',winner=w where code=c; insert into log(room_code,round,kind,data) values(c,r.round,'win',jsonb_build_object('winner',w));
    else
      update rooms set phase='night',round=round+1,
        phase_ends=now()+make_interval(secs=>coalesce((cfg->>'night')::int,60)) where code=c;
      insert into log(room_code,round,kind) values(c,r.round+1,'night');
    end if;
  end if;
end $$;

create function host_skip(c text) returns void language plpgsql security definer set search_path=public as $$
begin
  if not exists(select 1 from rooms where code=c and host=auth.uid()) then raise exception 'host only'; end if;
  update rooms set phase_ends=now() where code=c; perform tick(c);
end $$;

create function remove_player(c text, u uuid) returns void language plpgsql security definer set search_path=public as $$
begin
  if not exists(select 1 from rooms where code=c and host=auth.uid() and phase='lobby') then raise exception 'host only, lobby only'; end if;
  delete from players where room_code=c and uid=u and uid<>auth.uid();
end $$;

create function rematch(c text) returns void language plpgsql security definer set search_path=public as $$
begin
  if not exists(select 1 from rooms where code=c and host=auth.uid() and phase='over') then raise exception 'host only'; end if;
  delete from secrets where room_code=c; delete from night_actions where room_code=c; delete from votes where room_code=c;
  delete from chat where room_code=c; delete from log where room_code=c; delete from private_results where room_code=c;
  update players set alive=true where room_code=c;
  update rooms set phase='lobby',round=0,winner=null,last_prot=null,phase_ends=null where code=c;
end $$;

revoke execute on function tick(text), check_win(text) from public, anon, authenticated;
grant execute on function create_room, join_room, update_cfg, heartbeat, start_game, submit_night, submit_vote,
  send_chat, mafia_mates, host_skip, remove_player, rematch, is_member, my_role, room_over to authenticated;
-- tick() is internal. Clients drive timeouts with: select public.poke(code) (see README note), or a pg_cron job every 5s.
create function poke(c text) returns void language sql security definer set search_path=public as $$ select tick(c) $$;
grant execute on function poke to authenticated;

-- ===== BOTS =====
alter table players add column if not exists is_bot bool not null default false;

create or replace function add_bot(c text) returns void
language plpgsql security definer set search_path=public as $$
declare n int; k int;
begin
  if not exists(select 1 from rooms where code=c and host=auth.uid() and phase='lobby') then raise exception 'host only, lobby only'; end if;
  select count(*) into n from players where room_code=c;
  if n>=25 then raise exception 'room full'; end if;
  k:=n+1;
  loop exit when not exists(select 1 from players where room_code=c and name='Bot '||k); k:=k+1; end loop;
  -- last_seen far in the future so bots are never marked offline
  insert into players(room_code,uid,name,is_bot,last_seen) values(c,gen_random_uuid(),'Bot '||k,true,now()+interval '100 years');
end $$;

-- Bots act with fixed, rules-checked random choices. Same validity rules as human players.
create or replace function bot_act(c text) returns void
language plpgsql security definer set search_path=public as $$
declare r rooms;
begin
  select * into r from rooms where code=c;
  if r.phase='night' then
    insert into night_actions(room_code,round,uid,target)
    select c,r.round,b.uid,
      (select p.uid from players p join secrets t on t.room_code=p.room_code and t.uid=p.uid
        where p.room_code=c and p.alive
          and (p.uid<>b.uid or b.role='doctor')
          and (t.role<>'mafia' or b.role<>'mafia')
          and (p.uid is distinct from r.last_prot or b.role<>'doctor')
        order by random() limit 1)
    from (select p.uid,s.role from players p join secrets s on s.room_code=p.room_code and s.uid=p.uid
          where p.room_code=c and p.is_bot and p.alive and s.role in ('mafia','doctor','detective')) b
    where not exists(select 1 from night_actions n where n.room_code=c and n.round=r.round and n.uid=b.uid)
    on conflict do nothing;
  elsif r.phase='voting' then
    insert into votes(room_code,round,uid,target)
    select c,r.round,b.uid,
      case when random()<0.15 then null else
      (select p.uid from players p join secrets t on t.room_code=p.room_code and t.uid=p.uid
        where p.room_code=c and p.alive and p.uid<>b.uid and (t.role<>'mafia' or b.role<>'mafia')
        order by random() limit 1) end
    from (select p.uid,s.role from players p join secrets s on s.room_code=p.room_code and s.uid=p.uid
          where p.room_code=c and p.is_bot and p.alive) b
    where not exists(select 1 from votes v where v.room_code=c and v.round=r.round and v.uid=b.uid)
    on conflict do nothing;
  end if;
end $$;

create or replace function poke(c text) returns void
language plpgsql security definer set search_path=public as $$
begin perform bot_act(c); perform tick(c); end $$;

revoke execute on function bot_act(text) from public, anon, authenticated;
grant execute on function add_bot(text), poke(text) to authenticated;
