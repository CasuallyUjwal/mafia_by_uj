-- Run once in the Supabase SQL Editor. Restores the 5-player minimum and adds bots.
create or replace function start_game(c text) returns void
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
