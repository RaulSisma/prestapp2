-- PRESTAPP | Migración inicial para Supabase PostgreSQL
-- Ejecutar UNA vez en Supabase > SQL Editor. No usa Supabase Auth.
create extension if not exists pgcrypto;
create extension if not exists citext;
create type public.rol_usuario as enum ('ADMIN', 'COBRADOR');
create type public.estado_cliente as enum ('ACTIVO', 'INACTIVO');
create type public.frecuencia_pago as enum ('DIARIO', 'SEMANAL', 'QUINCENAL', 'MENSUAL');
create type public.estado_prestamo as enum ('PENDIENTE', 'ACTIVO', 'PAGADO', 'EN_MORA', 'ANULADO');
create type public.tipo_pago as enum ('CUOTA_REGULAR', 'ABONO_EXTRA');

create table public.usuarios (
 id uuid primary key default gen_random_uuid(), nombre varchar(120) not null check (length(trim(nombre)) >= 3),
 correo citext not null unique, documento varchar(30) not null unique, password_hash text not null,
 rol public.rol_usuario not null default 'COBRADOR', telefono varchar(25), activo boolean not null default true,
 ultimo_acceso_at timestamptz, created_at timestamptz not null default now(), updated_at timestamptz not null default now());
create table public.rutas (
 id uuid primary key default gen_random_uuid(), nombre varchar(120) not null unique,
 usuario_id uuid references public.usuarios(id) on delete set null, descripcion text, activa boolean not null default true,
 created_at timestamptz not null default now(), updated_at timestamptz not null default now());
create table public.clientes (
 id uuid primary key default gen_random_uuid(), ruta_id uuid not null references public.rutas(id) on delete restrict,
 nombre varchar(150) not null, documento varchar(30), telefono varchar(25) not null, direccion text not null, barrio varchar(100) not null, alias varchar(80),
 foto_casa text, foto_cliente text, foto_documento text, estado public.estado_cliente not null default 'ACTIVO',
 orden_visita integer not null default 0 check (orden_visita >= 0), created_at timestamptz not null default now(), updated_at timestamptz not null default now(), unique (ruta_id, orden_visita));
create table public.prestamos (
 id uuid primary key default gen_random_uuid(), cliente_id uuid not null references public.clientes(id) on delete restrict,
 monto numeric(14,2) not null check (monto > 0), interes numeric(7,4) not null check (interes >= 0 and interes <= 1000),
 monto_total numeric(14,2) not null check (monto_total >= monto), saldo numeric(14,2) not null check (saldo >= 0 and saldo <= monto_total),
 cuotas_totales smallint not null check (cuotas_totales > 0), cuotas_pagadas smallint not null default 0 check (cuotas_pagadas between 0 and cuotas_totales), valor_cuota numeric(14,2) not null check (valor_cuota > 0),
 fecha_inicio date not null default current_date, tipo_pago public.frecuencia_pago not null default 'DIARIO', estado public.estado_prestamo not null default 'ACTIVO',
 creado_por uuid references public.usuarios(id) on delete set null, created_at timestamptz not null default now(), updated_at timestamptz not null default now());
create table public.pagos (
 id uuid primary key default gen_random_uuid(), prestamo_id uuid not null references public.prestamos(id) on delete restrict,
 fecha timestamptz not null default now(), valor numeric(14,2) not null check (valor > 0), tipo public.tipo_pago not null default 'CUOTA_REGULAR', num_cuota smallint check (num_cuota > 0), observaciones text,
 registrado_por uuid references public.usuarios(id) on delete set null, anulado_at timestamptz, anulado_por uuid references public.usuarios(id) on delete set null, motivo_anulacion text, created_at timestamptz not null default now(), check ((anulado_at is null) = (motivo_anulacion is null)));
create table public.auditoria (id bigint generated always as identity primary key, tabla text not null, operacion text not null, registro_id uuid not null, usuario_id uuid references public.usuarios(id) on delete set null, datos_antes jsonb, datos_despues jsonb, created_at timestamptz not null default now());
create index idx_rutas_usuario on public.rutas(usuario_id); create index idx_clientes_ruta_orden on public.clientes(ruta_id, orden_visita); create index idx_prestamos_cliente_estado on public.prestamos(cliente_id, estado); create index idx_pagos_prestamo_fecha on public.pagos(prestamo_id, fecha desc) where anulado_at is null;

create or replace function public.touch_updated_at() returns trigger language plpgsql as $$ begin new.updated_at=now(); return new; end $$;
create trigger usuarios_touch before update on public.usuarios for each row execute function public.touch_updated_at(); create trigger rutas_touch before update on public.rutas for each row execute function public.touch_updated_at(); create trigger clientes_touch before update on public.clientes for each row execute function public.touch_updated_at(); create trigger prestamos_touch before update on public.prestamos for each row execute function public.touch_updated_at();
create or replace function public.recalcular_prestamo(p_id uuid) returns void language plpgsql security definer set search_path=public as $$ declare total numeric(14,2); pagado numeric(14,2); cuotas smallint; begin select monto_total into total from prestamos where id=p_id for update; if not found then raise exception 'Préstamo inexistente'; end if; select coalesce(sum(valor),0),count(*) filter(where tipo='CUOTA_REGULAR') into pagado,cuotas from pagos where prestamo_id=p_id and anulado_at is null; update prestamos set saldo=greatest(0,total-pagado),cuotas_pagadas=least(cuotas_totales,cuotas),estado=case when pagado>=total then 'PAGADO'::estado_prestamo else 'ACTIVO'::estado_prestamo end where id=p_id; end $$;
create or replace function public.pagos_recalcular() returns trigger language plpgsql security definer set search_path=public as $$ begin perform recalcular_prestamo(coalesce(new.prestamo_id,old.prestamo_id)); return coalesce(new,old); end $$;
create trigger pagos_recalcular after insert or update or delete on public.pagos for each row execute function public.pagos_recalcular();

-- Vista que nunca expone password_hash al navegador.
create or replace view public.usuarios_publicos with (security_invoker=true) as select id,nombre,correo::text as correo,documento,rol::text as rol,telefono,activo,created_at from public.usuarios;
create or replace function public.iniciar_sesion(p_correo text,p_password text) returns table(id uuid,nombre varchar,correo text,documento varchar,rol text,telefono varchar,activo boolean,created_at timestamptz) language plpgsql security definer set search_path=public as $$ begin return query select u.id,u.nombre,u.correo::text,u.documento,u.rol::text,u.telefono,u.activo,u.created_at from usuarios u where lower(u.correo::text)=lower(trim(p_correo)) and u.activo and u.password_hash=crypt(p_password,u.password_hash); if found then update usuarios set ultimo_acceso_at=now() where correo::text ilike trim(p_correo); end if; end $$;
create or replace function public.crear_usuario_manual(p_nombre text,p_correo text,p_documento text,p_rol text,p_telefono text default null) returns public.usuarios_publicos language sql security definer set search_path=public as $$ insert into usuarios(nombre,correo,documento,password_hash,rol,telefono) values(trim(p_nombre),lower(trim(p_correo))::citext,trim(p_documento),crypt(trim(p_documento),gen_salt('bf')),p_rol::rol_usuario,nullif(trim(p_telefono),'')) returning id,nombre,correo::text,documento,rol::text,telefono,activo,created_at $$;
create or replace function public.cambiar_clave_manual(p_usuario_id uuid,p_clave text) returns void language sql security definer set search_path=public as $$ update usuarios set password_hash=crypt(p_clave,gen_salt('bf')) where id=p_usuario_id $$;
create or replace function public.actualizar_usuario_manual(p_usuario_id uuid,p_nombre text,p_correo text,p_documento text,p_rol text,p_telefono text,p_activo boolean) returns void language sql security definer set search_path=public as $$ update usuarios set nombre=trim(p_nombre),correo=lower(trim(p_correo))::citext,documento=trim(p_documento),rol=p_rol::rol_usuario,telefono=nullif(trim(p_telefono),''),activo=p_activo where id=p_usuario_id $$;

-- Sin Supabase Auth no puede existir aislamiento real por usuario desde una SPA: la anon key es pública. Estas políticas hacen funcionar la app; use Edge Functions/sesión propia firmada si se requiere seguridad multiusuario.
alter table public.usuarios enable row level security; alter table public.rutas enable row level security; alter table public.clientes enable row level security; alter table public.prestamos enable row level security; alter table public.pagos enable row level security;
grant usage on schema public to anon; grant select on public.usuarios_publicos,public.rutas,public.clientes,public.prestamos,public.pagos to anon; grant insert,update,delete on public.rutas,public.clientes,public.prestamos,public.pagos to anon; grant execute on function public.iniciar_sesion(text,text),public.crear_usuario_manual(text,text,text,text,text),public.cambiar_clave_manual(uuid,text),public.actualizar_usuario_manual(uuid,text,text,text,text,text,boolean) to anon;
create policy spa_rutas on public.rutas for all to anon using(true) with check(true); create policy spa_clientes on public.clientes for all to anon using(true) with check(true); create policy spa_prestamos on public.prestamos for all to anon using(true) with check(true); create policy spa_pagos on public.pagos for all to anon using(true) with check(true);
select public.crear_usuario_manual('Administrador Principal','admin@prestapp.com','CAMBIAR-CLAVE-INICIAL','ADMIN',null);
