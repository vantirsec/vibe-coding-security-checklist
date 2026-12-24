-- Supabase self-check, by Vantir (vantir.dev)
-- Paste into the SQL editor of YOUR OWN Supabase project and run it.
-- It only reads your schema: it changes nothing and sends nothing anywhere.
-- Each row is something to look at. No rows means none of these mistakes were found.
-- It cannot see your app code, edge functions or keys in your frontend.
-- What it checks that Supabase's own Security Advisor does not: policies that let every signed-in user in
-- (not only literal true), storage policies that check the bucket but not the owner, and user-updatable
-- power columns. The rest overlaps with the advisor on purpose, so one query shows the whole picture.

with
findings(severity, check_name, object, why, fix) as (

  -- 1. Tables anyone with your public key can read and write
  --    (only tables the API can reach: since October 2026 a new table is not granted to anon until you say so)
  select 'critical', 'RLS is off', format('%I.%I', n.nspname, c.relname),
         'RLS is off and the table is reachable through the API, so anyone with your public (anon) key can read and change every row.',
         format('alter table %I.%I enable row level security; then add policies for who may read what.', n.nspname, c.relname)
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
  where n.nspname = 'public' and c.relkind in ('r','p') and not c.relrowsecurity
    and (has_table_privilege('anon', c.oid, 'select') or has_table_privilege('authenticated', c.oid, 'select')
      or has_table_privilege('anon', c.oid, 'insert') or has_table_privilege('authenticated', c.oid, 'insert')
      or has_table_privilege('anon', c.oid, 'update') or has_table_privilege('authenticated', c.oid, 'update'))

  union all
  -- 2. Policies that let everyone in: true, "signed in", or "has the authenticated role", without saying whose row
  select case when p.roles && array['anon','public']::name[] and p.cmd <> 'SELECT' then 'critical' else 'high' end,
         'Policy allows everyone',
         format('%I.%I: "%s" (%s, for %s)', p.schemaname, p.tablename, p.policyname, p.cmd, array_to_string(p.roles, ', ')),
         case when p.roles && array['anon','public']::name[]
              then 'This policy is true for every visitor, signed in or not. Fine only if every row is meant to be public (blog posts, a product list). Never for anything personal.'
              else 'This policy is true for every signed-in user, so any account can reach every other account''s rows.' end,
         'Replace it with a real condition on the row, usually auth.uid() = user_id.'
  from pg_policies p
  where p.schemaname in ('public','storage')
    and (   trim(coalesce(p.qual,''))       ~* '^\(?(true|auth\.uid\(\) is not null|auth\.role\(\) = ''authenticated''::text|auth\.jwt\(\) is not null)\)?$'
         or trim(coalesce(p.with_check,'')) ~* '^\(?(true|auth\.uid\(\) is not null|auth\.role\(\) = ''authenticated''::text|auth\.jwt\(\) is not null)\)?$')

  union all
  -- 3. Policies that trust user_metadata: the user can edit that themselves from the browser
  select 'critical', 'Policy trusts user_metadata',
         format('%I.%I: "%s" (%s)', p.schemaname, p.tablename, p.policyname, p.cmd),
         'user_metadata is set by the user (supabase.auth.updateUser), so anyone can give themselves whatever this policy looks for, such as role = admin.',
         'Read roles from app_metadata (which only your server can set) or from a table the user cannot write, and never from user_metadata in a policy.'
  from pg_policies p
  where p.schemaname in ('public','storage')
    and (coalesce(p.qual,'') ilike '%user_metadata%' or coalesce(p.with_check,'') ilike '%user_metadata%'
      or coalesce(p.qual,'') ilike '%raw_user_meta_data%' or coalesce(p.with_check,'') ilike '%raw_user_meta_data%')

  union all
  -- 4. Views that skip RLS (they run with the owner's rights)
  select 'high', 'View skips RLS', format('%I.%I', n.nspname, c.relname),
         'Views run as their owner by default, so RLS on the tables underneath does not apply to whoever reads the view.',
         format('alter view %I.%I set (security_invoker = true);', n.nspname, c.relname)
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
  where n.nspname = 'public' and c.relkind = 'v'
    and not coalesce(c.reloptions::text[] && array['security_invoker=true','security_invoker=on','security_invoker=1'], false)
    and (has_table_privilege('anon', c.oid, 'select') or has_table_privilege('authenticated', c.oid, 'select'))

  union all
  -- 5. Views over auth.users: emails and metadata of every account, readable through the API
  select 'critical', 'View exposes auth.users', format('%I.%I', n.nspname, c.relname),
         'This view reads auth.users. Through the API it hands out every account''s email, phone and metadata.',
         format('Drop the view or revoke select on %I.%I from anon, authenticated; expose a public.profiles table with only the columns you mean to share.', n.nspname, c.relname)
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
  where n.nspname = 'public' and c.relkind in ('v','m')
    and exists (
      select 1 from pg_rewrite r join pg_depend d on d.objid = r.oid and d.classid = 'pg_rewrite'::regclass
      join pg_class t on t.oid = d.refobjid join pg_namespace tn on tn.oid = t.relnamespace
      where r.ev_class = c.oid and tn.nspname = 'auth' and t.relname = 'users')
    and (has_table_privilege('anon', c.oid, 'select') or has_table_privilege('authenticated', c.oid, 'select'))

  union all
  -- 6. Materialized views and foreign tables in the API: RLS does not apply to them
  select 'review', 'No RLS on this kind of object', format('%I.%I (%s)', n.nspname, c.relname, case c.relkind when 'm' then 'materialized view' else 'foreign table' end),
         'Row Level Security does not apply to materialized views or foreign tables. Anyone the API lets select from it gets every row.',
         format('revoke select on %I.%I from anon, authenticated; and read it through a security-invoker view or a function that filters.', n.nspname, c.relname)
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
  where n.nspname = 'public' and c.relkind in ('m','f')
    and (has_table_privilege('anon', c.oid, 'select') or has_table_privilege('authenticated', c.oid, 'select'))

  union all
  -- 7. Functions that run with elevated rights and can be called from the browser
  select 'review', 'Security definer function', format('%I.%I(%s)', n.nspname, p.proname, pg_get_function_identity_arguments(p.oid)),
         case when p.pronargs > 0
              then 'Runs with the owner''s rights and skips RLS, and takes arguments. If one is a user id or other filter, any user can pass someone else''s.'
              else 'Runs with the owner''s rights and skips RLS. If it returns rows, it returns them to whoever calls it, with no filter at all.' end,
         'Use auth.uid() inside the function instead of trusting arguments, switch to security invoker, or revoke execute from anon and authenticated.'
  from pg_proc p join pg_namespace n on n.oid = p.pronamespace
  where n.nspname = 'public' and p.prosecdef
    and (p.pronargs > 0 or p.proretset)        -- no arguments and a single value back (is_admin()) is a helper, not a leak
    and p.prorettype <> 'trigger'::regtype     -- triggers cannot be called from the browser
    and (has_function_privilege('anon', p.oid, 'execute') or has_function_privilege('authenticated', p.oid, 'execute'))

  union all
  -- 8. Public storage buckets
  select 'review', 'Public bucket', format('storage bucket %s', b.id),
         'Every file in a public bucket can be downloaded by anyone who has or guesses its URL, whatever your policies say.',
         'Fine for logos and images meant to be public. For user uploads, make the bucket private and use signed URLs.'
  from storage.buckets b
  where b.public

  union all
  -- 9. Storage read policies that check the bucket but not whose file it is
  select 'high', 'Storage policy checks bucket only', format('storage.objects: "%s" (%s)', p.policyname, p.cmd),
         'The policy only checks the bucket name, so any user it covers can read every file in that bucket, including other users'' uploads.',
         'Add an owner check, for example (storage.foldername(name))[1] = auth.uid()::text.'
  from pg_policies p
  where p.schemaname = 'storage' and p.tablename = 'objects'
    and p.cmd in ('SELECT','ALL')
    and coalesce(p.qual,'') ilike '%bucket_id%'
    and coalesce(p.qual,'') not ilike '%auth.uid()%'
    and coalesce(p.qual,'') not ilike '%auth.jwt()%'
    and coalesce(p.qual,'') not ilike '%owner%'
    and trim(coalesce(p.qual,'')) <> 'true'

  union all
  -- 10. Users can update their own row, including columns that give them power
  select 'high', 'User can change a sensitive column', format('%I.%I.%I via "%s"', p.schemaname, p.tablename, col.column_name, p.policyname),
         'Users may update their own row, and nothing stops them changing this column too, for example making themselves an admin.',
         format('revoke update on %I.%I from anon, authenticated; then grant update on only the columns users may edit (not %I). Or guard it with a trigger.', p.schemaname, p.tablename, col.column_name)
  from pg_policies p
  join information_schema.columns col on col.table_schema = p.schemaname and col.table_name = p.tablename
  where p.schemaname = 'public' and p.cmd in ('UPDATE','ALL')
    and p.roles && array['authenticated','public']::name[]
    and col.column_name in ('role','roles','is_admin','admin','is_staff','plan','tier','credits','balance','subscription_status','is_verified','verified')
    and has_column_privilege('authenticated', format('%I.%I', p.schemaname, p.tablename), col.column_name, 'update')
)
select severity, check_name, object, why, fix
from findings
order by case severity when 'critical' then 1 when 'high' then 2 else 3 end, check_name, object;
