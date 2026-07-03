const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');
const path = require('path');

const app = express();
app.use(express.json({ limit: '50mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// PostgreSQL connection via DATABASE_URL (ej: postgresql://user:pass@host:5432/db)
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && !process.env.DATABASE_URL.includes('localhost')
    ? { rejectUnauthorized: false }
    : false,
});

async function initDB() {
  await pool.query(`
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
  `);
  console.log('Tablas creadas/verificadas');
}

// Helper: wrappeador async para Express 4
function asyncHandler(fn) {
  return (req, res, next) =>
    Promise.resolve(fn(req, res, next)).catch((e) =>
      res.status(500).json({ error: e.message })
    );
}

// ======================= MIDDLEWARE =======================
async function requireAuth(req, res, next) {
  const token = req.headers.authorization;
  if (!token) return res.status(401).json({ error: 'No autorizado' });
  try {
    await pool.query(`DELETE FROM sesiones WHERE creado < NOW() - INTERVAL '1 day'`);
    const result = await pool.query('SELECT * FROM sesiones WHERE token = $1', [token]);
    if (result.rows.length === 0)
      return res.status(401).json({ error: 'Sesión inválida o expirada' });
    req.usuarioId = result.rows[0].usuario_id;
    next();
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
}

// ======================= AUTH =======================
app.post(
  '/api/auth/register',
  asyncHandler(async (req, res) => {
    const { nombre, password } = req.body;
    if (!nombre || !password || password.length < 4) {
      return res
        .status(400)
        .json({ error: 'Nombre y contraseña (mín. 4 caracteres) requeridos' });
    }
    const existing = await pool.query('SELECT id FROM usuarios LIMIT 1');
    if (existing.rows.length > 0)
      return res.status(400).json({ error: 'Ya existe un usuario registrado' });

    const hash = bcrypt.hashSync(password, 12);
    const result = await pool.query(
      'INSERT INTO usuarios (nombre, password_hash) VALUES ($1, $2) RETURNING id',
      [nombre, hash]
    );
    const token = uuidv4();
    await pool.query(
      'INSERT INTO sesiones (token, usuario_id) VALUES ($1, $2)',
      [token, result.rows[0].id]
    );
    res.json({ token, nombre });
  })
);

app.post(
  '/api/auth/login',
  asyncHandler(async (req, res) => {
    const { password } = req.body;
    const user = await pool.query('SELECT * FROM usuarios LIMIT 1');
    if (user.rows.length === 0)
      return res
        .status(400)
        .json({ error: 'No hay usuario registrado. Crea una cuenta primero.' });
    if (!bcrypt.compareSync(password, user.rows[0].password_hash)) {
      return res.status(401).json({ error: 'Contraseña incorrecta' });
    }
    const token = uuidv4();
    await pool.query(
      'INSERT INTO sesiones (token, usuario_id) VALUES ($1, $2)',
      [token, user.rows[0].id]
    );
    res.json({ token, nombre: user.rows[0].nombre });
  })
);

app.post('/api/auth/logout', requireAuth, (req, res) => {
  pool.query('DELETE FROM sesiones WHERE token = $1', [
    req.headers.authorization,
  ]);
  res.json({ ok: true });
});

app.get(
  '/api/auth/check',
  requireAuth,
  asyncHandler(async (req, res) => {
    const result = await pool.query('SELECT nombre FROM usuarios WHERE id = $1', [
      req.usuarioId,
    ]);
    res.json({ ok: true, nombre: result.rows[0].nombre });
  })
);

app.post(
  '/api/auth/reset',
  requireAuth,
  asyncHandler(async (req, res) => {
    const { password, passwordNueva } = req.body;
    if (!passwordNueva || passwordNueva.length < 4) {
      return res
        .status(400)
        .json({ error: 'La nueva contraseña debe tener al menos 4 caracteres' });
    }
    const user = await pool.query('SELECT * FROM usuarios WHERE id = $1', [
      req.usuarioId,
    ]);
    if (!bcrypt.compareSync(password, user.rows[0].password_hash)) {
      return res.status(401).json({ error: 'Contraseña actual incorrecta' });
    }
    const hash = bcrypt.hashSync(passwordNueva, 12);
    await pool.query('UPDATE usuarios SET password_hash = $1 WHERE id = $2', [
      hash,
      req.usuarioId,
    ]);
    const currentToken = req.headers.authorization;
    await pool.query('DELETE FROM sesiones WHERE token != $1', [currentToken]);
    res.json({ ok: true });
  })
);

// ======================= ALUMNOS =======================
app.get(
  '/api/alumnos',
  requireAuth,
  asyncHandler(async (req, res) => {
    const { grado } = req.query;
    const result = grado
      ? await pool.query(
          'SELECT * FROM alumnos WHERE grado = $1 ORDER BY nombre',
          [grado]
        )
      : await pool.query('SELECT * FROM alumnos ORDER BY nombre');
    res.json(result.rows);
  })
);

app.post(
  '/api/alumnos',
  requireAuth,
  asyncHandler(async (req, res) => {
    const { grado, nombre } = req.body;
    if (!grado || !nombre)
      return res.status(400).json({ error: 'Faltan datos' });
    const result = await pool.query(
      'INSERT INTO alumnos (grado, nombre) VALUES ($1, $2) RETURNING id',
      [grado, nombre.trim()]
    );
    res.json({ id: result.rows[0].id });
  })
);

app.put(
  '/api/alumnos/:id',
  requireAuth,
  asyncHandler(async (req, res) => {
    const { nombre } = req.body;
    await pool.query('UPDATE alumnos SET nombre = $1 WHERE id = $2', [
      nombre.trim(),
      req.params.id,
    ]);
    res.json({ ok: true });
  })
);

app.delete(
  '/api/alumnos/:id',
  requireAuth,
  asyncHandler(async (req, res) => {
    await pool.query('DELETE FROM alumnos WHERE id = $1', [req.params.id]);
    res.json({ ok: true });
  })
);

// ======================= ASISTENCIA =======================
app.get(
  '/api/asistencia',
  requireAuth,
  asyncHandler(async (req, res) => {
    const { grado, fecha } = req.query;
    if (grado && fecha) {
      const row = await pool.query(
        'SELECT * FROM asistencia WHERE grado = $1 AND fecha = $2',
        [grado, fecha]
      );
      if (row.rows[0]) row.rows[0].registros = JSON.parse(row.rows[0].registros);
      res.json(row.rows[0] || null);
    } else if (grado) {
      const rows = await pool.query(
        'SELECT * FROM asistencia WHERE grado = $1 ORDER BY fecha',
        [grado]
      );
      rows.rows.forEach((r) => (r.registros = JSON.parse(r.registros)));
      res.json(rows.rows);
    } else {
      const rows = await pool.query('SELECT * FROM asistencia');
      res.json(rows.rows);
    }
  })
);

app.put(
  '/api/asistencia',
  requireAuth,
  asyncHandler(async (req, res) => {
    const { id, grado, fecha, registros } = req.body;
    const json = JSON.stringify(registros);
    if (id) {
      await pool.query('UPDATE asistencia SET registros = $1 WHERE id = $2', [
        json,
        id,
      ]);
      res.json({ id: Number(id) });
    } else {
      const result = await pool.query(
        `INSERT INTO asistencia (grado, fecha, registros) VALUES ($1, $2, $3)
         ON CONFLICT (grado, fecha) DO UPDATE SET registros = EXCLUDED.registros
         RETURNING id`,
        [grado, fecha, json]
      );
      res.json({ id: result.rows[0].id });
    }
  })
);

// ======================= CALIFICACIONES =======================
app.get(
  '/api/calificaciones',
  requireAuth,
  asyncHandler(async (req, res) => {
    const { grado, alumnoId } = req.query;
    if (alumnoId) {
      const row = await pool.query(
        'SELECT * FROM calificaciones WHERE "alumnoId" = $1',
        [Number(alumnoId)]
      );
      if (row.rows[0]) row.rows[0].parciales = JSON.parse(row.rows[0].parciales);
      return res.json(row.rows[0] || null);
    }
    const result = grado
      ? await pool.query(
          'SELECT * FROM calificaciones WHERE grado = $1',
          [grado]
        )
      : await pool.query('SELECT * FROM calificaciones');
    result.rows.forEach((r) => (r.parciales = JSON.parse(r.parciales)));
    res.json(result.rows);
  })
);

app.put(
  '/api/calificaciones',
  requireAuth,
  asyncHandler(async (req, res) => {
    const items = Array.isArray(req.body) ? req.body : [req.body];
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      for (const item of items) {
        if (item.id) {
          await client.query(
            'UPDATE calificaciones SET grado=$1, "alumnoId"=$2, parciales=$3 WHERE id=$4',
            [item.grado, item.alumnoId, JSON.stringify(item.parciales), item.id]
          );
        } else {
          await client.query(
            `INSERT INTO calificaciones (grado, "alumnoId", parciales) VALUES ($1, $2, $3)
             ON CONFLICT ("alumnoId") DO UPDATE SET grado=EXCLUDED.grado, parciales=EXCLUDED.parciales`,
            [item.grado, item.alumnoId, JSON.stringify(item.parciales)]
          );
        }
      }
      await client.query('COMMIT');
      res.json({ ok: true });
    } catch (e) {
      await client.query('ROLLBACK');
      throw e;
    } finally {
      client.release();
    }
  })
);

// ======================= PLANES =======================
app.get(
  '/api/planes',
  requireAuth,
  asyncHandler(async (req, res) => {
    const { grado } = req.query;
    const result = await pool.query(
      'SELECT * FROM planes WHERE grado = $1 ORDER BY anio DESC, semana DESC',
      [grado]
    );
    res.json(result.rows);
  })
);

app.post(
  '/api/planes',
  requireAuth,
  asyncHandler(async (req, res) => {
    const { grado, semana, anio, contenido, creado } = req.body;
    const result = await pool.query(
      'INSERT INTO planes (grado, semana, anio, contenido, creado) VALUES ($1, $2, $3, $4, $5) RETURNING id',
      [grado, semana, anio, contenido, creado || new Date().toISOString()]
    );
    res.json({ id: result.rows[0].id });
  })
);

app.put(
  '/api/planes/:id',
  requireAuth,
  asyncHandler(async (req, res) => {
    const { semana, anio, contenido } = req.body;
    await pool.query(
      'UPDATE planes SET semana=$1, anio=$2, contenido=$3 WHERE id=$4',
      [semana, anio, contenido, req.params.id]
    );
    res.json({ ok: true });
  })
);

app.delete(
  '/api/planes/:id',
  requireAuth,
  asyncHandler(async (req, res) => {
    await pool.query('DELETE FROM planes WHERE id = $1', [req.params.id]);
    res.json({ ok: true });
  })
);

// ======================= COMPUTADORAS =======================
app.get(
  '/api/computadoras',
  requireAuth,
  asyncHandler(async (req, res) => {
    const { grado } = req.query;
    const result = await pool.query(
      'SELECT * FROM computadoras WHERE grado = $1 ORDER BY numero',
      [grado]
    );
    result.rows.forEach((r) => {
      if (r.alumnosMateria) r.alumnosMateria = JSON.parse(r.alumnosMateria);
    });
    res.json(result.rows);
  })
);

app.put(
  '/api/computadoras',
  requireAuth,
  asyncHandler(async (req, res) => {
    const items = Array.isArray(req.body) ? req.body : [req.body];
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      for (const item of items) {
        const matJson = item.alumnosMateria
          ? JSON.stringify(item.alumnosMateria)
          : null;
        if (item.id) {
          await client.query(
            `UPDATE computadoras SET "alumno1Id"=$1, "alumno2Id"=$2, "alumnosMateria"=$3, notas=$4 WHERE id=$5`,
            [
              item.alumno1Id || null,
              item.alumno2Id || null,
              matJson,
              item.notas || null,
              item.id,
            ]
          );
        } else {
          await client.query(
            `INSERT INTO computadoras (grado, numero, "alumno1Id", "alumno2Id", "alumnosMateria", notas)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (grado, numero) DO UPDATE SET
               "alumno1Id"=EXCLUDED."alumno1Id",
               "alumno2Id"=EXCLUDED."alumno2Id",
               "alumnosMateria"=EXCLUDED."alumnosMateria",
               notas=EXCLUDED.notas`,
            [
              item.grado,
              item.numero,
              item.alumno1Id || null,
              item.alumno2Id || null,
              matJson,
              item.notas || null,
            ]
          );
        }
      }
      await client.query('COMMIT');
      res.json({ ok: true });
    } catch (e) {
      await client.query('ROLLBACK');
      throw e;
    } finally {
      client.release();
    }
  })
);

// ======================= CAL_BTP =======================
app.get(
  '/api/cal_btp',
  requireAuth,
  asyncHandler(async (req, res) => {
    const { materiaKey, alumnoId } = req.query;
    if (materiaKey && alumnoId) {
      const row = await pool.query(
        'SELECT * FROM cal_btp WHERE "materiaKey" = $1 AND "alumnoId" = $2',
        [materiaKey, Number(alumnoId)]
      );
      if (row.rows[0]) row.rows[0].parciales = JSON.parse(row.rows[0].parciales);
      res.json(row.rows[0] || null);
    } else if (materiaKey) {
      const rows = await pool.query(
        'SELECT * FROM cal_btp WHERE "materiaKey" = $1',
        [materiaKey]
      );
      rows.rows.forEach((r) => (r.parciales = JSON.parse(r.parciales)));
      res.json(rows.rows);
    } else {
      res.json([]);
    }
  })
);

app.put(
  '/api/cal_btp',
  requireAuth,
  asyncHandler(async (req, res) => {
    const items = Array.isArray(req.body) ? req.body : [req.body];
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      for (const item of items) {
        if (item.id) {
          await client.query(
            'UPDATE cal_btp SET "materiaKey"=$1, "alumnoId"=$2, parciales=$3 WHERE id=$4',
            [
              item.materiaKey,
              item.alumnoId,
              JSON.stringify(item.parciales),
              item.id,
            ]
          );
        } else {
          await client.query(
            `INSERT INTO cal_btp ("materiaKey", "alumnoId", parciales) VALUES ($1, $2, $3)
             ON CONFLICT ("materiaKey", "alumnoId") DO UPDATE SET parciales=EXCLUDED.parciales`,
            [item.materiaKey, item.alumnoId, JSON.stringify(item.parciales)]
          );
        }
      }
      await client.query('COMMIT');
      res.json({ ok: true });
    } catch (e) {
      await client.query('ROLLBACK');
      throw e;
    } finally {
      client.release();
    }
  })
);

// ======================= SEMILLA =======================
app.get(
  '/api/semilla',
  requireAuth,
  asyncHandler(async (req, res) => {
    const row = await pool.query(
      "SELECT value FROM meta WHERE key = 'semilla_cargada'"
    );
    res.json({ cargada: row.rows.length > 0 && row.rows[0].value === '1' });
  })
);

app.post(
  '/api/semilla',
  requireAuth,
  asyncHandler(async (req, res) => {
    const { alumnos } = req.body;
    if (!alumnos || !Array.isArray(alumnos))
      return res.status(400).json({ error: 'Formato inválido' });
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      for (const a of alumnos) {
        await client.query(
          'INSERT INTO alumnos (grado, nombre) VALUES ($1, $2)',
          [a.grado, a.nombre]
        );
      }
      await client.query(
        `INSERT INTO meta (key, value) VALUES ('semilla_cargada', '1')
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`
      );
      await client.query('COMMIT');
      res.json({ ok: true });
    } catch (e) {
      await client.query('ROLLBACK');
      throw e;
    } finally {
      client.release();
    }
  })
);

// ======================= EXPORTAR / IMPORTAR =======================
app.get(
  '/api/exportar',
  requireAuth,
  asyncHandler(async (req, res) => {
    const stores = [
      'alumnos',
      'asistencia',
      'calificaciones',
      'planes',
      'computadoras',
      'cal_btp',
    ];
    const dump = { fechaExportacion: new Date().toISOString(), datos: {} };
    for (const s of stores) {
      const result = await pool.query(`SELECT * FROM ${s}`);
      result.rows.forEach((r) => {
        if (r.registros && typeof r.registros === 'string')
          r.registros = JSON.parse(r.registros);
        if (r.parciales && typeof r.parciales === 'string')
          r.parciales = JSON.parse(r.parciales);
        if (r.alumnosMateria && typeof r.alumnosMateria === 'string')
          r.alumnosMateria = JSON.parse(r.alumnosMateria);
      });
      dump.datos[s] = result.rows;
    }
    res.json(dump);
  })
);

app.post(
  '/api/importar',
  requireAuth,
  asyncHandler(async (req, res) => {
    const dump = req.body;
    if (!dump || !dump.datos)
      return res.status(400).json({ error: 'Formato inválido' });
    const stores = [
      'alumnos',
      'asistencia',
      'calificaciones',
      'planes',
      'computadoras',
      'cal_btp',
    ];
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      for (const s of stores) {
        await client.query(`DELETE FROM ${s}`);
        const rows = dump.datos[s] || [];
        for (const r of rows) {
          const keys = Object.keys(r);
          const vals = keys.map((k) => {
            const v = r[k];
            return typeof v === 'object' && v !== null ? JSON.stringify(v) : v;
          });
          const placeholders = keys
            .map((_, i) => `$${i + 1}`)
            .join(',');
          const quotedKeys = keys
            .map((k) => (/[A-Z]/.test(k) ? `"${k}"` : k))
            .join(',');
          await client.query(
            `INSERT INTO ${s} (${quotedKeys}) VALUES (${placeholders})`,
            vals
          );
        }
      }
      await client.query('COMMIT');
      res.json({ ok: true });
    } catch (e) {
      await client.query('ROLLBACK');
      throw e;
    } finally {
      client.release();
    }
  })
);

// ======================= SERVIDOR ESTÁTICO =======================
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ======================= INICIO =======================
const PORT = process.env.PORT || 3000;

initDB()
  .then(() => {
    app.listen(PORT, '0.0.0.0', () => {
      console.log(`╔══════════════════════════════════════════╗`);
      console.log(`║   SISTEMA DOCENTE — Servidor Propio     ║`);
      console.log(`║   http://localhost:${PORT}${' '.repeat(
        7 - String(PORT).length
      )}║`);
      console.log(`╚══════════════════════════════════════════╝`);
    });
  })
  .catch((err) => {
    console.error('Error al iniciar la base de datos:', err);
    process.exit(1);
  });
