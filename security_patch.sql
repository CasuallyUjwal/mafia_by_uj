-- Run once after schema.sql: hides the Doctor's previous target (last_prot) from players.
revoke select on rooms from authenticated;
grant select (code,host,cfg,phase,round,phase_ends,winner,created_at) on rooms to authenticated;
