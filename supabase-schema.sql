create table if not exists public.seeker_profiles (
  user_id uuid primary key references auth.users (id) on delete cascade,
  full_name text not null,
  email text not null,
  governorate text not null,
  experience text not null default '',
  specialization text not null,
  skills text not null default '',
  bio text not null default '',
  recommendations jsonb not null default '[]'::jsonb,
  is_public boolean not null default false,
  updated_at timestamptz not null default now()
);

create table if not exists public.seeker_documents (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  category text not null check (category in ('cv', 'certificate', 'document')),
  storage_path text not null unique,
  file_name text not null,
  file_size bigint not null check (file_size > 0),
  constraint seeker_cv_size_limit check (
    category <> 'cv' or file_size <= 5242880
  ),
  content_type text not null,
  created_at timestamptz not null default now(),
  constraint seeker_documents_owner_path check (
    (storage.foldername(storage_path))[1] = user_id::text
  )
);

alter table public.seeker_profiles
  add column if not exists recommendations jsonb not null default '[]'::jsonb;

alter table public.seeker_profiles enable row level security;
alter table public.seeker_documents enable row level security;

grant select on public.seeker_profiles, public.seeker_documents to anon, authenticated;
grant insert, update, delete on public.seeker_profiles, public.seeker_documents to authenticated;

drop policy if exists "Public can read published seeker profiles" on public.seeker_profiles;
create policy "Public can read published seeker profiles"
  on public.seeker_profiles for select to anon, authenticated
  using (is_public or user_id = (select auth.uid()));

drop policy if exists "Seekers can create their profile" on public.seeker_profiles;
create policy "Seekers can create their profile"
  on public.seeker_profiles for insert to authenticated
  with check (user_id = (select auth.uid()));

drop policy if exists "Seekers can update their profile" on public.seeker_profiles;
create policy "Seekers can update their profile"
  on public.seeker_profiles for update to authenticated
  using (user_id = (select auth.uid()))
  with check (user_id = (select auth.uid()));

drop policy if exists "Seekers can delete their profile" on public.seeker_profiles;
create policy "Seekers can delete their profile"
  on public.seeker_profiles for delete to authenticated
  using (user_id = (select auth.uid()));

drop policy if exists "Public can read documents of published profiles" on public.seeker_documents;
create policy "Public can read documents of published profiles"
  on public.seeker_documents for select to anon, authenticated
  using (
    user_id = (select auth.uid())
    or exists (
      select 1
      from public.seeker_profiles p
      where p.user_id = seeker_documents.user_id
        and p.is_public
    )
  );

drop policy if exists "Seekers can add their own documents" on public.seeker_documents;
create policy "Seekers can add their own documents"
  on public.seeker_documents for insert to authenticated
  with check (
    user_id = (select auth.uid())
    and (storage.foldername(storage_path))[1] = (select auth.uid())::text
  );

drop policy if exists "Seekers can update their own documents" on public.seeker_documents;
create policy "Seekers can update their own documents"
  on public.seeker_documents for update to authenticated
  using (user_id = (select auth.uid()))
  with check (
    user_id = (select auth.uid())
    and (storage.foldername(storage_path))[1] = (select auth.uid())::text
  );

drop policy if exists "Seekers can delete their own documents" on public.seeker_documents;
create policy "Seekers can delete their own documents"
  on public.seeker_documents for delete to authenticated
  using (user_id = (select auth.uid()));

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
  'seeker-files',
  'seeker-files',
  false,
  10485760,
  array[
    'application/pdf',
    'application/msword',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'image/jpeg',
    'image/png'
  ]
)
on conflict (id) do update
set public = false,
    file_size_limit = excluded.file_size_limit,
    allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists "Seekers can upload files to their own folder" on storage.objects;
create policy "Seekers can upload files to their own folder"
  on storage.objects for insert to authenticated
  with check (
    bucket_id = 'seeker-files'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

drop policy if exists "Owners and public profiles can download seeker files" on storage.objects;
create policy "Owners and public profiles can download seeker files"
  on storage.objects for select to anon, authenticated
  using (
    bucket_id = 'seeker-files'
    and (
      (storage.foldername(name))[1] = (select auth.uid())::text
      or exists (
        select 1
        from public.seeker_documents d
        join public.seeker_profiles p on p.user_id = d.user_id
        where d.storage_path = name
          and p.is_public
      )
    )
  );

drop policy if exists "Seekers can update files in their own folder" on storage.objects;
create policy "Seekers can update files in their own folder"
  on storage.objects for update to authenticated
  using (
    bucket_id = 'seeker-files'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  )
  with check (
    bucket_id = 'seeker-files'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

drop policy if exists "Seekers can delete files in their own folder" on storage.objects;
create policy "Seekers can delete files in their own folder"
  on storage.objects for delete to authenticated
  using (
    bucket_id = 'seeker-files'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );
