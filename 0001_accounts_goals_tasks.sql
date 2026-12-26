-- =============================================================================
-- EVOLVE 2027 migration 0001 (revision 4)
-- Core schema: profiles, goals, tasks, consent history, audit log, derived views,
-- Row Level Security, explicit privileges and triggers.
--
-- STATUS: NOT EXECUTED. Not tested against PostgreSQL or Supabase.
-- REQUIRES: PostgreSQL 15 or later; Supabase Auth; Supabase Storage (for 0002);
--           the Supabase roles anon, authenticated and service_role.
-- RUN AS: the migration owner (postgres). Run once, on a schema without these objects.
-- ORDER: 0001 first, then 0002. Later changes go in new numbered files.
-- TRANSACTION: the whole file runs in one transaction (begin/commit below).
--
-- Principles:
--   * Each user-owned row is isolated by auth.uid() through RLS.
--   * Privileges are granted explicitly. Nothing relies on default grants.
--   * Consent and audit records are append-only. Clients cannot change or delete them.
--   * Adult confirmation is a self-declaration. It is NOT proof of verified age.
--   * No social functionality is created. Only consent and eligibility groundwork.
-- =============================================================================

begin;

-- ---------------------------------------------------------------------------
-- 1. Tables
-- ---------------------------------------------------------------------------

-- Profiles: one row per account. Owner-only. Never add a public or social policy here.
create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  display_name text not null default '' check (char_length(display_name) <= 80),
  timezone text not null default 'UTC' check (char_length(timezone) <= 64),
  -- Storage path inside the private 'avatars' bucket. First segment must be the owner's id.
  avatar_path text check (avatar_path is null or split_part(avatar_path, '/', 1) = id::text),
  planning_period text not null default 'week' check (planning_period in ('week', 'month')),
  theme_preference text not null default 'system' check (theme_preference in ('system', 'light', 'dark')),
  hidden_dashboard_sections text[] not null default '{}',
  -- Current state of the self-declared adult confirmation. Mirrors the latest
  -- 'adult_self_declaration' consent event. NOT proof of age. Written only by
  -- confirm_adult_self_declaration() and withdraw_adult_self_declaration().
  adult_confirmed_at timestamptz,
  adult_confirmation_method text check (adult_confirmation_method in ('self_declared')),
  constraint profiles_adult_fields_paired
    check ((adult_confirmed_at is null) = (adult_confirmation_method is null)),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- Goals. Owned by one user.
create table public.goals (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  title text not null check (btrim(title) <> '' and char_length(title) <= 160),
  description text check (char_length(description) <= 4000),
  horizon text not null check (horizon in ('daily', 'monthly', 'yearly', 'long_term')),
  target_date date,
  priority text not null default 'medium' check (priority in ('high', 'medium', 'low')),
  -- Used only when the goal has no linked tasks. Ignored when tasks exist.
  manual_progress smallint check (manual_progress between 0 and 100),
  status text not null default 'active' check (status in ('active', 'completed')),
  completed_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  -- Target of the composite foreign key from tasks. Guarantees task-goal ownership.
  constraint goals_id_user_unique unique (id, user_id),
  constraint goals_completion_consistent check ((status = 'completed') = (completed_at is not null))
);

-- Tasks. Owned by one user, optionally linked to a goal owned by the same user.
create table public.tasks (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  goal_id uuid,
  title text not null check (btrim(title) <> '' and char_length(title) <= 200),
  description text check (char_length(description) <= 4000),
  due_date date,
  priority text not null default 'medium' check (priority in ('high', 'medium', 'low')),
  status text not null default 'open' check (status in ('open', 'completed')),
  completed_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  -- The pair (goal_id, user_id) must match a goal row. A task cannot reference another user's goal.
  -- PostgreSQL 15+: only goal_id is nulled when the goal is deleted.
  constraint tasks_goal_same_owner foreign key (goal_id, user_id)
    references public.goals (id, user_id) on delete set null (goal_id),
  constraint tasks_completion_consistent check ((status = 'completed') = (completed_at is not null))
);

-- Consent subjects: maps an account to a random key used by the consent history.
-- Deleting the account removes this row (cascade), which leaves the history
-- without a link to a person.
create table public.consent_subjects (
  user_id uuid primary key references auth.users (id) on delete cascade,
  subject_key uuid not null unique default gen_random_uuid()
);

-- Consent history: append-only. One row per grant, withdrawal or change.
-- subject_key is deliberately NOT a foreign key. A foreign key would tie the
-- history to the mapping table and block erasure.
create table public.consent_events (
  id bigint generated always as identity primary key,
  subject_key uuid not null,
  kind text not null check (kind in (
    'terms', 'privacy', 'adult_self_declaration', 'social_participation',
    'public_profile', 'public_avatar', 'discoverability', 'message_notifications')),
  granted boolean not null,
  document_version text not null check (char_length(document_version) between 1 and 32),
  recorded_at timestamptz not null default now()
);
create index consent_events_subject_kind_idx on public.consent_events (subject_key, kind, id desc);

-- Audit log: append-only record of administrative actions.
-- Actor and target are stored as plain values, not foreign keys, so they survive
-- account deletion and are not cascaded away.
create table public.audit_log (
  id bigint generated always as identity primary key,
  occurred_at timestamptz not null default now(),
  actor_id uuid,
  actor_kind text not null check (actor_kind in ('admin', 'system')),
  action text not null check (char_length(action) between 1 and 80),
  target_type text not null check (char_length(target_type) between 1 and 40),
  target_id text not null check (char_length(target_id) between 1 and 80),
  reason text check (char_length(reason) <= 500),
  before_state jsonb,
  after_state jsonb
);
create index audit_log_occurred_idx on public.audit_log (occurred_at);
create index audit_log_target_idx on public.audit_log (target_type, target_id);

create index goals_user_horizon_idx on public.goals (user_id, horizon);
create index tasks_user_due_idx on public.tasks (user_id, due_date);
create index tasks_goal_idx on public.tasks (goal_id);

-- ---------------------------------------------------------------------------
-- 2. Functions
-- Every function below uses SET search_path = '' and schema-qualifies every
-- object it references. Security definer functions run with the owner's rights,
-- so they must never trust a client-supplied user id.
-- ---------------------------------------------------------------------------

create or replace function public.set_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

create or replace function public.validate_profile_timezone()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if not exists (select 1 from pg_catalog.pg_timezone_names where name = new.timezone) then
    raise exception 'Unknown timezone: %', new.timezone using errcode = '22023';
  end if;
  return new;
end;
$$;

-- Rejects UPDATE, DELETE and TRUNCATE on append-only tables. Applies to every role.
create or replace function public.reject_history_change()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  raise exception 'Append-only table %: % is not allowed', tg_table_name, tg_op
    using errcode = '42501';
end;
$$;

-- True only for the admin role AND an MFA-verified session (aal2).
-- The role is stored in app_metadata, which only the service role can write.
-- Invoker function: it reads the caller's own JWT claims.
create or replace function public.is_evolve_admin()
returns boolean
language sql
stable
set search_path = ''
as $$
  select coalesce(
    (auth.jwt() -> 'app_metadata' ->> 'evolve_role') = 'admin'
    and (auth.jwt() ->> 'aal') = 'aal2',
    false);
$$;

-- The pseudonymous consent key of the caller, or null. Invoker function.
create or replace function public.current_subject_key()
returns uuid
language sql
stable
set search_path = ''
as $$
  select cs.subject_key
  from public.consent_subjects cs
  where cs.user_id = (select auth.uid());
$$;

-- True when the caller has an adult self-declaration on record AND the latest
-- social_participation consent is a grant. Withdrawing either one makes this false.
-- Invoker function: caller-scoped only. Social features in later phases must use
-- their own checks; this function is groundwork, not social functionality.
create or replace function public.is_social_participation_active()
returns boolean
language sql
stable
set search_path = ''
as $$
  select
    exists (
      select 1
      from public.profiles p
      where p.id = (select auth.uid())
        and p.adult_confirmed_at is not null)
    and coalesce((
      select e.granted
      from public.consent_events e
      where e.subject_key = (select public.current_subject_key())
        and e.kind = 'social_participation'
      order by e.id desc
      limit 1), false);
$$;

-- Records a grant or withdrawal of a consent kind for the caller.
-- Adult declarations have their own functions. Social consent needs a declaration.
create or replace function public.record_consent(
  p_kind text,
  p_granted boolean,
  p_version text)
returns bigint
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_uid uuid := (select auth.uid());
  v_key uuid;
  v_adult timestamptz;
  v_id bigint;
begin
  if v_uid is null then
    raise exception 'Not authenticated' using errcode = '42501';
  end if;
  if p_kind = 'adult_self_declaration' then
    raise exception 'Use confirm_adult_self_declaration or withdraw_adult_self_declaration' using errcode = '22023';
  end if;
  if p_kind not in ('terms', 'privacy', 'social_participation',
                    'public_profile', 'public_avatar', 'discoverability', 'message_notifications') then
    raise exception 'Unknown consent kind' using errcode = '22023';
  end if;
  if p_granted is null then
    raise exception 'Grant flag is required' using errcode = '22004';
  end if;
  if p_version is null or char_length(p_version) not between 1 and 32 then
    raise exception 'Invalid document version' using errcode = '22023';
  end if;
  select subject_key into v_key from public.consent_subjects where user_id = v_uid;
  if v_key is null then
    raise exception 'Consent subject missing for this account' using errcode = 'P0002';
  end if;
  if p_kind = 'social_participation' and p_granted then
    select adult_confirmed_at into v_adult from public.profiles where id = v_uid;
    if v_adult is null then
      raise exception 'Adult self-declaration required first' using errcode = '42501';
    end if;
  end if;
  insert into public.consent_events (subject_key, kind, granted, document_version)
  values (v_key, p_kind, p_granted, p_version)
  returning id into v_id;
  return v_id;
end;
$$;

-- Records the caller's adult self-declaration. A declaration, not a verification.
create or replace function public.confirm_adult_self_declaration(p_version text)
returns timestamptz
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_uid uuid := (select auth.uid());
  v_key uuid;
  v_now timestamptz := now();
begin
  if v_uid is null then
    raise exception 'Not authenticated' using errcode = '42501';
  end if;
  if p_version is null or char_length(p_version) not between 1 and 32 then
    raise exception 'Invalid document version' using errcode = '22023';
  end if;
  select subject_key into v_key from public.consent_subjects where user_id = v_uid;
  if v_key is null then
    raise exception 'Consent subject missing for this account' using errcode = 'P0002';
  end if;
  update public.profiles
     set adult_confirmed_at = v_now,
         adult_confirmation_method = 'self_declared'
   where id = v_uid;
  insert into public.consent_events (subject_key, kind, granted, document_version, recorded_at)
  values (v_key, 'adult_self_declaration', true, p_version, v_now);
  return v_now;
end;
$$;

-- Withdraws the caller's adult self-declaration. Eligibility is removed at once.
-- If social participation was granted, it is withdrawn in the same transaction,
-- so a later new declaration does not restore social access on its own.
create or replace function public.withdraw_adult_self_declaration(p_version text)
returns timestamptz
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_uid uuid := (select auth.uid());
  v_key uuid;
  v_now timestamptz := now();
  v_social_granted boolean;
begin
  if v_uid is null then
    raise exception 'Not authenticated' using errcode = '42501';
  end if;
  if p_version is null or char_length(p_version) not between 1 and 32 then
    raise exception 'Invalid document version' using errcode = '22023';
  end if;
  select subject_key into v_key from public.consent_subjects where user_id = v_uid;
  if v_key is null then
    raise exception 'Consent subject missing for this account' using errcode = 'P0002';
  end if;
  if not exists (select 1 from public.profiles
                 where id = v_uid and adult_confirmed_at is not null) then
    raise exception 'No adult self-declaration is on record' using errcode = '22023';
  end if;
  select coalesce((
    select e.granted from public.consent_events e
    where e.subject_key = v_key and e.kind = 'social_participation'
    order by e.id desc limit 1), false)
  into v_social_granted;

  update public.profiles
     set adult_confirmed_at = null,
         adult_confirmation_method = null
   where id = v_uid;
  insert into public.consent_events (subject_key, kind, granted, document_version, recorded_at)
  values (v_key, 'adult_self_declaration', false, p_version, v_now);
  if v_social_granted then
    insert into public.consent_events (subject_key, kind, granted, document_version, recorded_at)
    values (v_key, 'social_participation', false, p_version, v_now);
  end if;
  return v_now;
end;
$$;

-- Audit writer for administrators. Actor is the authenticated caller, never a parameter.
-- Requires the admin role AND an MFA-verified session.
-- Not yet called by any operation. Future administrative functions must call this.
create or replace function public.record_admin_audit(
  p_action text,
  p_target_type text,
  p_target_id text,
  p_reason text,
  p_before jsonb,
  p_after jsonb)
returns bigint
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_uid uuid := (select auth.uid());
  v_id bigint;
begin
  if v_uid is null or not (select public.is_evolve_admin()) then
    raise exception 'Administrator session with MFA required' using errcode = '42501';
  end if;
  insert into public.audit_log
    (actor_id, actor_kind, action, target_type, target_id, reason, before_state, after_state)
  values
    (v_uid, 'admin', p_action, p_target_type, p_target_id, p_reason, p_before, p_after)
  returning id into v_id;
  return v_id;
end;
$$;

-- Audit writer for the service role, used by server functions such as account
-- suspension. The server must verify the administrator's session before calling it.
-- This function checks that the supplied actor holds the admin role in app_metadata.
-- It cannot check MFA, because no session exists here. Not yet called by any operation.
create or replace function public.record_service_audit(
  p_actor_id uuid,
  p_action text,
  p_target_type text,
  p_target_id text,
  p_reason text,
  p_before jsonb,
  p_after jsonb)
returns bigint
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_id bigint;
begin
  if p_actor_id is null then
    raise exception 'An acting administrator id is required' using errcode = '22004';
  end if;
  if not exists (
    select 1 from auth.users u
    where u.id = p_actor_id
      and (u.raw_app_meta_data ->> 'evolve_role') = 'admin') then
    raise exception 'Actor is not an administrator' using errcode = '42501';
  end if;
  insert into public.audit_log
    (actor_id, actor_kind, action, target_type, target_id, reason, before_state, after_state)
  values
    (p_actor_id, 'admin', p_action, p_target_type, p_target_id, p_reason, p_before, p_after)
  returning id into v_id;
  return v_id;
end;
$$;

-- ---------------------------------------------------------------------------
-- 3. Triggers and bootstrap
-- ---------------------------------------------------------------------------

create trigger profiles_set_updated_at before update on public.profiles
  for each row execute function public.set_updated_at();
create trigger goals_set_updated_at before update on public.goals
  for each row execute function public.set_updated_at();
create trigger tasks_set_updated_at before update on public.tasks
  for each row execute function public.set_updated_at();
create trigger profiles_validate_timezone before insert or update of timezone on public.profiles
  for each row execute function public.validate_profile_timezone();

create trigger consent_events_append_only before update or delete on public.consent_events
  for each row execute function public.reject_history_change();
create trigger consent_events_no_truncate before truncate on public.consent_events
  for each statement execute function public.reject_history_change();
create trigger audit_log_append_only before update or delete on public.audit_log
  for each row execute function public.reject_history_change();
create trigger audit_log_no_truncate before truncate on public.audit_log
  for each statement execute function public.reject_history_change();

-- Creates the profile and consent subject for each new account.
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, display_name)
  values (new.id, left(coalesce(new.raw_user_meta_data ->> 'display_name', ''), 80));
  insert into public.consent_subjects (user_id) values (new.id);
  return new;
end;
$$;

create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

-- Accounts that existed before this migration get their rows too.
insert into public.profiles (id)
select id from auth.users
on conflict (id) do nothing;

insert into public.consent_subjects (user_id)
select id from auth.users
on conflict (user_id) do nothing;

-- ---------------------------------------------------------------------------
-- 4. Derived views (security_invoker: each view applies the caller's RLS)
-- ---------------------------------------------------------------------------

create view public.goal_summary with (security_invoker = true) as
select
  g.id as goal_id,
  g.user_id,
  count(t.id) as task_count,
  count(t.id) filter (where t.status = 'completed') as completed_task_count,
  case
    when count(t.id) > 0
      then round(100.0 * count(t.id) filter (where t.status = 'completed') / count(t.id))::int
    else g.manual_progress
  end as progress_percent,
  case when count(t.id) > 0 then 'tasks' else 'manual' end as progress_source,
  (g.status = 'active' and g.target_date is not null
     and g.target_date < (now() at time zone p.timezone)::date) as is_overdue
from public.goals g
join public.profiles p on p.id = g.user_id
left join public.tasks t on t.goal_id = g.id and t.user_id = g.user_id
group by g.id, g.user_id, g.manual_progress, g.status, g.target_date, p.timezone;

create view public.task_summary with (security_invoker = true) as
select
  t.id as task_id,
  t.user_id,
  (t.status = 'open' and t.due_date is not null
     and t.due_date < (now() at time zone p.timezone)::date) as is_overdue
from public.tasks t
join public.profiles p on p.id = t.user_id;

create view public.consent_current with (security_invoker = true) as
select distinct on (e.subject_key, e.kind)
  e.subject_key, e.kind, e.granted, e.document_version, e.recorded_at
from public.consent_events e
order by e.subject_key, e.kind, e.id desc;

-- ---------------------------------------------------------------------------
-- 5. Row Level Security
-- ---------------------------------------------------------------------------

alter table public.profiles enable row level security;
alter table public.goals enable row level security;
alter table public.tasks enable row level security;
alter table public.consent_subjects enable row level security;
alter table public.consent_events enable row level security;
alter table public.audit_log enable row level security;

-- Profiles: read and update own row. No insert or delete by clients.
create policy profiles_select_own on public.profiles
  for select to authenticated using ((select auth.uid()) = id);
create policy profiles_update_own on public.profiles
  for update to authenticated
  using ((select auth.uid()) = id)
  with check ((select auth.uid()) = id);

-- Goals: full control of own rows.
create policy goals_select_own on public.goals
  for select to authenticated using ((select auth.uid()) = user_id);
create policy goals_insert_own on public.goals
  for insert to authenticated with check ((select auth.uid()) = user_id);
create policy goals_update_own on public.goals
  for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);
create policy goals_delete_own on public.goals
  for delete to authenticated using ((select auth.uid()) = user_id);

-- Tasks: full control of own rows.
create policy tasks_select_own on public.tasks
  for select to authenticated using ((select auth.uid()) = user_id);
create policy tasks_insert_own on public.tasks
  for insert to authenticated with check ((select auth.uid()) = user_id);
create policy tasks_update_own on public.tasks
  for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);
create policy tasks_delete_own on public.tasks
  for delete to authenticated using ((select auth.uid()) = user_id);

-- Consent subjects: owner may read their own mapping. No client writes.
create policy consent_subjects_select_own on public.consent_subjects
  for select to authenticated using ((select auth.uid()) = user_id);

-- Consent events: owner may read their own history. No insert, update or delete
-- policy exists. Writes happen only through the security definer functions above.
create policy consent_events_select_own on public.consent_events
  for select to authenticated
  using (subject_key = (select public.current_subject_key()));

-- Audit log: readable only by an MFA-verified administrator. No client writes.
create policy audit_log_select_admin on public.audit_log
  for select to authenticated
  using ((select public.is_evolve_admin()));

-- ---------------------------------------------------------------------------
-- 6. Privileges (explicit; no reliance on default grants)
-- ---------------------------------------------------------------------------

-- Step 1: remove every privilege that client roles might hold on these objects.
-- REVOKE ALL covers SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES and TRIGGER.
revoke all on public.profiles, public.goals, public.tasks,
              public.consent_subjects, public.consent_events, public.audit_log
  from anon, authenticated;
revoke all on public.goal_summary, public.task_summary, public.consent_current
  from anon, authenticated;

-- Step 2: grant only what each role needs.

-- profiles: read own row; update six named columns. No insert, no delete.
grant select on public.profiles to authenticated;
grant update (display_name, timezone, avatar_path, planning_period,
              theme_preference, hidden_dashboard_sections)
  on public.profiles to authenticated;

-- goals: full row access under RLS. Ownership columns are not updatable.
grant select, insert, delete on public.goals to authenticated;
grant update (title, description, horizon, target_date, priority,
              manual_progress, status, completed_at)
  on public.goals to authenticated;

-- tasks: full row access under RLS. Ownership columns are not updatable.
grant select, insert, delete on public.tasks to authenticated;
grant update (title, description, due_date, priority, status, completed_at, goal_id)
  on public.tasks to authenticated;

-- Consent and audit history: read only. Writes happen only in security definer functions.
grant select on public.consent_subjects to authenticated;
grant select on public.consent_events to authenticated;
grant select on public.audit_log to authenticated;

-- Views: read only. They run with the caller's rights, so the caller also needs
-- select on the underlying tables, granted above.
grant select on public.goal_summary, public.task_summary, public.consent_current
  to authenticated;

-- Step 3: functions. PUBLIC execute is removed first, then granted per role.
revoke execute on function public.set_updated_at() from public, anon, authenticated;
revoke execute on function public.validate_profile_timezone() from public, anon, authenticated;
revoke execute on function public.reject_history_change() from public, anon, authenticated;
revoke execute on function public.handle_new_user() from public, anon, authenticated;

revoke execute on function public.is_evolve_admin() from public, anon;
grant execute on function public.is_evolve_admin() to authenticated;

revoke execute on function public.current_subject_key() from public, anon;
grant execute on function public.current_subject_key() to authenticated;

revoke execute on function public.is_social_participation_active() from public, anon;
grant execute on function public.is_social_participation_active() to authenticated;

revoke execute on function public.record_consent(text, boolean, text) from public, anon;
grant execute on function public.record_consent(text, boolean, text) to authenticated;

revoke execute on function public.confirm_adult_self_declaration(text) from public, anon;
grant execute on function public.confirm_adult_self_declaration(text) to authenticated;

revoke execute on function public.withdraw_adult_self_declaration(text) from public, anon;
grant execute on function public.withdraw_adult_self_declaration(text) to authenticated;

revoke execute on function public.record_admin_audit(text, text, text, text, jsonb, jsonb)
  from public, anon;
grant execute on function public.record_admin_audit(text, text, text, text, jsonb, jsonb)
  to authenticated;

revoke execute on function public.record_service_audit(uuid, text, text, text, text, jsonb, jsonb)
  from public, anon, authenticated;
grant execute on function public.record_service_audit(uuid, text, text, text, text, jsonb, jsonb)
  to service_role;

commit;
