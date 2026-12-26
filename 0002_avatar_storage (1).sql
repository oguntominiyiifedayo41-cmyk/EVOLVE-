-- =============================================================================
-- EVOLVE 2027 migration 0002 (revision 3): private avatar bucket, Storage policies,
-- and a pre-check of every existing storage.objects policy that a client role could use.
--
-- STATUS: NOT EXECUTED. Not tested against Supabase Storage.
-- RUN AFTER: 0001. Run once.
-- TRANSACTION: one transaction. Any pre-check failure stops the run with no changes.
--
-- WHY THE PRE-CHECK EXISTS
-- Storage policies are combined with OR. Any existing permissive policy that
-- grants a client role access to avatar objects would override the owner-folder
-- rules created below. This pre-check stops the migration when such a policy
-- exists, or when a policy cannot be shown to be limited to another bucket.
-- Full procedure and limits: docs/MIGRATION_REVIEW.md, section 2.
--
-- Object path convention: <user_id>/<filename>, stored in profiles.avatar_path.
-- Public avatars (bucket 'public-avatars') are NOT created here. Social phase only.
-- =============================================================================

begin;

do $$
declare
  -- REVIEW LIST. Names of existing storage.objects policies that a person has read in
  -- full and confirmed cannot reach avatar objects outside the owner's folder.
  -- Empty by default. Add a name only after the review is recorded in
  -- docs/MIGRATION_REVIEW.md. The list is checked once, at migration time. It does
  -- not protect a policy that someone edits later.
  v_allowed text[] := array[]::text[];

  v_found boolean := false;
  v_public boolean;
  v_objects bigint := 0;
  v_outside bigint := 0;
  v_rls boolean;
  v_expr text;
  v_stripped text;
  v_scope text;
  v_class text;
  v_blockers text := '';
  v_blocker_count integer := 0;
  v_summary text := '';
  r record;
begin
  -- 1. Existing bucket state.
  select true, b.public into v_found, v_public
  from storage.buckets b where b.id = 'avatars';
  v_found := coalesce(v_found, false);

  if v_found then
    select count(*) into v_objects
    from storage.objects o where o.bucket_id = 'avatars';

    -- A public bucket with content may already be linked from outside.
    if v_public and v_objects > 0 then
      raise exception
        'Bucket avatars is public and holds % object(s). Migration stopped. Review existing links and objects, then migrate deliberately.',
        v_objects using errcode = '55000';
    end if;

    -- Objects outside a user folder would become unreachable under the new policies.
    select count(*) into v_outside
    from storage.objects o
    where o.bucket_id = 'avatars'
      and (
        (storage.foldername(o.name))[1] is null
        or (storage.foldername(o.name))[1] !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
      );
    if v_outside > 0 then
      raise exception
        'Bucket avatars holds % object(s) outside user folders. Migration stopped. Move or review them first.',
        v_outside using errcode = '55000';
    end if;
  end if;

  -- 2. Row level security must be enabled on storage.objects. Without it, no policy
  --    is enforced and every privilege granted to a client role applies directly.
  select c.relrowsecurity into v_rls
  from pg_catalog.pg_class c
  join pg_catalog.pg_namespace n on n.oid = c.relnamespace
  where n.nspname = 'storage' and c.relname = 'objects';

  if not coalesce(v_rls, false) then
    raise exception 'Row level security is not enabled on storage.objects. Migration stopped.'
      using errcode = '55000';
  end if;

  -- 3. Every existing permissive policy that a client role (public, anon or
  --    authenticated) could use on storage.objects, for any command.
  --    Restrictive policies only narrow access and are not considered here.
  --    Policies that name only other roles (for example service_role) do not
  --    apply to client requests and are not considered here.
  for r in
    select p.policyname, p.cmd, p.roles,
           coalesce(p.qual, '') as qual,
           coalesce(p.with_check, '') as with_check
    from pg_catalog.pg_policies p
    where p.schemaname = 'storage'
      and p.tablename = 'objects'
      and p.permissive = 'PERMISSIVE'
      and p.cmd in ('ALL', 'SELECT', 'INSERT', 'UPDATE', 'DELETE')
      and (array_position(p.roles, 'public'::name) is not null
           or array_position(p.roles, 'anon'::name) is not null
           or array_position(p.roles, 'authenticated'::name) is not null)
      and p.policyname not in ('avatars_select_own', 'avatars_insert_own',
                               'avatars_update_own', 'avatars_delete_own')
  loop
    v_expr := lower(btrim(r.qual || ' ' || r.with_check));
    -- Whitespace, parentheses and the literal 'true' removed. Empty means unconditional.
    v_stripped := regexp_replace(v_expr, '[\s()]|true', '', 'g');
    v_scope := substring(v_expr from 'bucket_id\s*=\s*''([^'']+)''');

    if v_stripped = '' then
      v_class := 'UNRESTRICTED';            -- grants every object in every bucket
    elsif position('avatars' in v_expr) > 0 then
      v_class := 'MENTIONS_AVATARS';      -- may grant avatar access by its own rule
    elsif v_scope is null or v_expr ~ '\mor\M' then
      v_class := 'UNRESOLVED';              -- no provable bucket limit, or an OR that may widen it
    elsif v_scope = 'avatars' then
      v_class := 'MENTIONS_AVATARS';
    else
      v_class := 'OTHER_BUCKET';            -- named bucket, no OR: cannot reach avatars
    end if;

    if v_class = 'OTHER_BUCKET' then
      null;
    elsif r.policyname::text = any (v_allowed) then
      v_class := v_class || ' (reviewed, allowlisted)';
    else
      v_blocker_count := v_blocker_count + 1;
      v_blockers := v_blockers || format(E'\n  - %s [%s] %s', r.policyname, r.cmd, v_class);
    end if;

    v_summary := v_summary || format(E'\n  - %s [%s] %s', r.policyname, r.cmd, v_class);
  end loop;

  if v_blocker_count > 0 then
    raise exception
      'Existing storage.objects policies could reach avatar objects or cannot be shown to be limited to another bucket. Migration stopped with no changes. Review each policy, then rerun. Policies:%',
      v_blockers using errcode = '55000';
  end if;

  if v_summary = '' then
    raise notice 'No existing client-visible permissive policies on storage.objects.';
  else
    raise notice 'Existing client-visible permissive policies on storage.objects, all classified as safe:%', v_summary;
  end if;
end;
$$;

-- Create the bucket, or enforce the private configuration if it already exists.
-- ON CONFLICT DO UPDATE is deliberate: DO NOTHING would leave a public bucket public.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('avatars', 'avatars', false, 2097152, array['image/png', 'image/jpeg', 'image/webp'])
on conflict (id) do update
  set public = false,
      file_size_limit = excluded.file_size_limit,
      allowed_mime_types = excluded.allowed_mime_types;

-- Policies owned by this migration. Dropped first so reruns are predictable.
-- Other policies on storage.objects are not touched.
drop policy if exists avatars_select_own on storage.objects;
drop policy if exists avatars_insert_own on storage.objects;
drop policy if exists avatars_update_own on storage.objects;
drop policy if exists avatars_delete_own on storage.objects;

create policy avatars_select_own on storage.objects
  for select to authenticated
  using (bucket_id = 'avatars'
         and (storage.foldername(name))[1] = (select auth.uid())::text);

create policy avatars_insert_own on storage.objects
  for insert to authenticated
  with check (bucket_id = 'avatars'
              and (storage.foldername(name))[1] = (select auth.uid())::text);

create policy avatars_update_own on storage.objects
  for update to authenticated
  using (bucket_id = 'avatars'
         and (storage.foldername(name))[1] = (select auth.uid())::text)
  with check (bucket_id = 'avatars'
              and (storage.foldername(name))[1] = (select auth.uid())::text);

create policy avatars_delete_own on storage.objects
  for delete to authenticated
  using (bucket_id = 'avatars'
         and (storage.foldername(name))[1] = (select auth.uid())::text);

-- Post-check: all four owned policies exist and apply to authenticated only.
do $$
declare
  v_our_policies integer;
begin
  select count(*) into strict v_our_policies
  from pg_catalog.pg_policies p
  where p.schemaname = 'storage' and p.tablename = 'objects'
    and p.policyname in ('avatars_select_own', 'avatars_insert_own',
                         'avatars_update_own', 'avatars_delete_own')
    and array_position(p.roles, 'authenticated'::name) is not null
    and array_position(p.roles, 'anon'::name) is null
    and array_position(p.roles, 'public'::name) is null;
  if v_our_policies <> 4 then
    raise exception 'Post-check failed: expected 4 avatar policies for authenticated, found %', v_our_policies
      using errcode = 'XX000';
  end if;
end;
$$;

commit;
