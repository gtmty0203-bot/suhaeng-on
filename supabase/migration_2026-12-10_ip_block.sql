-- 2026-12-10 IP 차단
-- 특정 IP에서의 로그인을 막고, 프론트에는 ip_blocked ("차단된 계정입니다")를 내려준다.
-- IP를 못 읽는 경우(req_ips() 빈 배열)에는 아무도 막지 않고 정상 로그인된다. (fail-open)

create table if not exists public.app_blocked_ips (
  ip text primary key,
  reason text,
  created_at timestamptz not null default now()
);
alter table public.app_blocked_ips enable row level security;
-- 정책 없음 = anon/authenticated는 읽기/쓰기 불가. SECURITY DEFINER 함수만 접근.

-- 요청 헤더에서 클라이언트 IP 후보들을 뽑는다.
create or replace function app_private.req_ips()
returns text[]
language plpgsql
stable
security definer
set search_path to ''
as $$
declare h json; out text[] := '{}';
begin
  begin
    h := nullif(current_setting('request.headers', true), '')::json;
  exception when others then
    return out;
  end;
  if h is null then return out; end if;
  if nullif(trim(h->>'cf-connecting-ip'), '') is not null then
    out := out || trim(h->>'cf-connecting-ip');
  end if;
  if nullif(trim(h->>'x-real-ip'), '') is not null then
    out := out || trim(h->>'x-real-ip');
  end if;
  if nullif(trim(h->>'x-forwarded-for'), '') is not null then
    out := out || (select array_agg(trim(x)) from unnest(string_to_array(h->>'x-forwarded-for', ',')) x where nullif(trim(x), '') is not null);
  end if;
  return out;
end $$;

create or replace function public.app_login(p_id text, p_pw text)
returns json
language plpgsql
security definer
set search_path to ''
as $function$
declare a public.app_accounts; t uuid;
begin
  if exists (select 1 from public.app_blocked_ips b where b.ip = any(app_private.req_ips())) then
    raise exception 'ip_blocked' using errcode = 'P0001';
  end if;
  select * into a from public.app_accounts where id = trim(p_id) and deleted_at is null;
  if a.id is null or a.pw_hash <> extensions.crypt(coalesce(p_pw, ''), a.pw_hash) then
    raise exception 'bad_login' using errcode = 'P0001';
  end if;
  insert into public.app_sessions(account_id) values (a.id) returning token into t;
  return json_build_object('token', t, 'user', json_build_object('id', a.id, 'name', a.name, 'role', a.role));
end $function$;

-- 차단 IP 등록 예시:
-- insert into public.app_blocked_ips(ip, reason) values ('121.152.20.172', '계정 도용');
