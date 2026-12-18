-- Supabase self-check, by Vantir (vantir.dev)
-- Paste into the SQL editor of YOUR OWN Supabase project and run it.
-- It only reads your schema: it changes nothing and sends nothing anywhere.
-- Each row is something to look at. No rows means none of these mistakes were found.
-- It cannot see your app code, edge functions or keys in your frontend.

with
findings(severity, check_name, object, why, fix) as (

  -- 1. Tables anyone with your public key can read and write
  select 'critical', 'RLS is off', format('%I.%I', n.nspname, c.relname),
         'RLS is off, so anyone with your public (anon) key can read and change every row.',
         format('alter table %I.%I enable row level security; then add policies for who may read what.', n.nspname, c.relname)
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
  where n.nspname = 'public' and c.relkind in ('r','p') and not c.relrowsecurity

  union all
  -- 2. Policies that let everyone in: using (true) / with check (true)
  select case when p.roles && array['anon','public']::name[] and p.cmd <> 'SELECT' then 'critical' else 'high' end,
         'Policy allows everyone',
         format('%I.%I: "%s" (%s, for %s)', p.schemaname, p.tablename, p.policyname, p.cmd, array_to_string(p.roles, ', ')),
         case when p.roles && array['anon','public']::name[]
              then 'This policy is true for every visitor, signed in or not. Fine only if every row is meant to be public (blog posts, a product list). Never for anything personal.'
              else 'This policy is true for every signed-in user, so any account can reach every other account''s rows.' end,
         'Replace true with a real condition, usually auth.uid() = user_id.'
  from pg_policies p
  where p.schemaname in ('public','storage')
    and (trim(coalesce(p.qual,'')) = 'true' or trim(coalesce(p.with_check,'')) = 'true')

  union all
  -- 3. Views that skip RLS (they run with the owner's rights)
  select 'high', 'View skips RLS', format('%I.%I', n.nspname, c.relname),
         'Views run as their owner by default, so RLS on the tables underneath does not apply to whoever reads the view.',
         format('alter view %I.%I set (security_invoker = true);', n.nspname, c.relname)
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
  where n.nspname = 'public' and c.relkind = 'v'
    and not coalesce(c.reloptions::text[] && array['security_invoker=true','security_invoker=on','security_invoker=1'], false)
    and (has_table_privilege('anon', c.oid, 'select') or has_table_privilege('authenticated', c.oid, 'select'))

  union all
  -- 4. Functions that run with elevated rights and can be called from the browser
  select 'review', 'Security definer function', format('%I.%I(%s)', n.nspname, p.proname, pg_get_function_identity_arguments(p.oid)),
         'Runs with the owner''s rights and skips RLS, and takes arguments. If one is a user id or other filter, any user can pass someone else''s.',
         'Use auth.uid() inside the function instead of trusting arguments, switch to security invoker, or revoke execute from anon and authenticated.'
  from pg_proc p join pg_namespace n on n.oid = p.pronamespace
  where n.nspname = 'public' and p.prosecdef
    and p.pronargs > 0                        -- no arguments: nothing for a user to swap
    and p.prorettype <> 'trigger'::regtype     -- triggers cannot be called from the browser
    and (has_function_privilege('anon', p.oid, 'execute') or has_function_privilege('authenticated', p.oid, 'execute'))

  union all
  -- 5. Public storage buckets
  select 'review', 'Public bucket', format('storage bucket %s', b.id),
         'Every file in a public bucket can be downloaded by anyone who has or guesses its URL, whatever your policies say.',
         'Fine for logos and images meant to be public. For user uploads, make the bucket private and use signed URLs.'
  from storage.buckets b
  where b.public

  union all
  -- 6. Storage read policies that check the bucket but not whose file it is
  select 'high', 'Storage policy checks bucket only', format('storage.objects: "%s" (%s)', p.policyname, p.cmd),
         'The policy only checks the bucket name, so any user it covers can read every file in that bucket, including other users'' uploads.',
         'Add an owner check, for example (storage.foldername(name))[1] = auth.uid()::text.'
  from pg_policies p
  where p.schemaname = 'storage' and p.tablename = 'objects'
    and p.cmd in ('SELECT','ALL')
    and coalesce(p.qual,'') ilike '%bucket_id%'
    and coalesce(p.qual,'') not ilike '%auth.uid()%'
    and coalesce(p.qual,'') not ilike '%owner%'
    and trim(coalesce(p.qual,'')) <> 'true'

  union all
  -- 7. Users can update their own row, including columns that give them power
  select 'high', 'User can change a sensitive column', format('%I.%I.%I via "%s"', p.schemaname, p.tablename, col.column_name, p.policyname),
         'Users may update their own row, and nothing stops them changing this column too, for example making themselves an admin.',
         format('revoke update (%I) on %I.%I from authenticated; or guard it with a trigger.', col.column_name, p.schemaname, p.tablename)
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
