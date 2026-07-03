-- Esquema para Supabase PostgreSQL
-- Pega esto en el SQL Editor de Supabase (https://app.supabase.com) y ejecútalo

CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT
);

CREATE TABLE IF NOT EXISTS usuarios (
  id SERIAL PRIMARY KEY,
  nombre TEXT NOT NULL,
  password_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sesiones (
  token TEXT PRIMARY KEY,
  usuario_id INTEGER NOT NULL REFERENCES usuarios(id),
  creado TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS alumnos (
  id SERIAL PRIMARY KEY,
  grado TEXT NOT NULL,
  nombre TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS asistencia (
  id SERIAL PRIMARY KEY,
  grado TEXT NOT NULL,
  fecha TEXT NOT NULL,
  registros TEXT NOT NULL,
  UNIQUE(grado, fecha)
);

CREATE TABLE IF NOT EXISTS calificaciones (
  id SERIAL PRIMARY KEY,
  grado TEXT NOT NULL,
  "alumnoId" INTEGER NOT NULL,
  parciales TEXT NOT NULL,
  UNIQUE("alumnoId")
);

CREATE TABLE IF NOT EXISTS planes (
  id SERIAL PRIMARY KEY,
  grado TEXT NOT NULL,
  semana INTEGER NOT NULL,
  anio INTEGER NOT NULL,
  contenido TEXT NOT NULL,
  creado TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS computadoras (
  id SERIAL PRIMARY KEY,
  grado TEXT NOT NULL,
  numero INTEGER NOT NULL,
  "alumno1Id" INTEGER,
  "alumno2Id" INTEGER,
  "alumnosMateria" TEXT,
  notas TEXT,
  UNIQUE(grado, numero)
);

CREATE TABLE IF NOT EXISTS cal_btp (
  id SERIAL PRIMARY KEY,
  "materiaKey" TEXT NOT NULL,
  "alumnoId" INTEGER NOT NULL,
  parciales TEXT NOT NULL,
  UNIQUE("materiaKey", "alumnoId")
);
