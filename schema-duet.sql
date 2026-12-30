-- ============================================================
-- 日記帳 (diary) : Duetから日記を受け取るための表（schema.sql のあとに実行）
-- SQL Editor に貼り付けて「Run」。何度実行しても安全です。
-- 今ある "diary-entries" には触れません。
--
--  diary-inbox   : Duetが入れる日記。日付だけ平文、見出しと本文は公開鍵で暗号化済み
--  diary-private : 日記帳だけの控え。合言葉で暗号化した「秘密鍵」と「消した印」
--  どちらも「読む・追加」だけ。更新・削除はできない
-- ============================================================
create table if not exists "diary-inbox" (
  id          bigint generated always as identity primary key,
  day         date not null,
  epk         text not null,   -- 使い捨て公開鍵（P-256・非圧縮65バイトのbase64）
  iv          text not null,   -- 12バイトのbase64
  ciphertext  text not null,   -- 暗号文＋認証タグのbase64
  created_at  timestamptz not null default now(),
  constraint diary_inbox_epk_len check (char_length(epk) = 88),
  constraint diary_inbox_iv_len check (char_length(iv) = 16),
  constraint diary_inbox_ct_len check (char_length(ciphertext) between 24 and 200000)
);
create table if not exists "diary-private" (
  id          bigint generated always as identity primary key,
  iv          text not null,
  ciphertext  text not null,
  created_at  timestamptz not null default now(),
  constraint diary_private_iv_len check (char_length(iv) = 16),
  constraint diary_private_ct_len check (char_length(ciphertext) between 24 and 4000)
);

alter table "diary-inbox" enable row level security;
alter table "diary-private" enable row level security;

drop policy if exists "diary_inbox_select" on "diary-inbox";
create policy "diary_inbox_select" on "diary-inbox" for select to anon using (true);
drop policy if exists "diary_inbox_insert" on "diary-inbox";
create policy "diary_inbox_insert" on "diary-inbox" for insert to anon with check (true);
drop policy if exists "diary_private_select" on "diary-private";
create policy "diary_private_select" on "diary-private" for select to anon using (true);
drop policy if exists "diary_private_insert" on "diary-private";
create policy "diary_private_insert" on "diary-private" for insert to anon with check (true);

-- 権限はいったん全部外し、公開キー(anon)に「読む・追加」だけを渡す
revoke all on "diary-inbox", "diary-private" from anon, authenticated;
grant select, insert on "diary-inbox", "diary-private" to anon;

-- created_at は必ずサーバー時刻（関数は schema.sql で作ったもの）
drop trigger if exists diary_inbox_created_at on "diary-inbox";
create trigger diary_inbox_created_at before insert on "diary-inbox"
  for each row execute function diary_force_created_at();
drop trigger if exists diary_private_created_at on "diary-private";
create trigger diary_private_created_at before insert on "diary-private"
  for each row execute function diary_force_created_at();

-- Realtime（届いた日記をすぐ表示）
do $$
declare t text;
begin
  foreach t in array array['diary-inbox', 'diary-private'] loop
    if not exists (select 1 from pg_publication_tables where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = t) then
      execute format('alter publication supabase_realtime add table public.%I', t);
    end if;
  end loop;
end $$;
