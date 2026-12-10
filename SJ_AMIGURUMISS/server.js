require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const path = require('path');
const { Pool } = require('pg');

const app = express();
app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// Conexion segura a PostgreSQL en la nube (Neon) con SSL/TLS
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

//  SEGURIDAD: HASH, FIRMA Y CIFRADO 
const SECRET = process.env.CRYPTO_SECRET || 'clave-por-defecto-cambiar-en-env';
const AES_KEY = crypto.createHash('sha256').update(SECRET).digest(); // 32 bytes para AES-256

// 1. Hash determinístico HMAC-SHA256 para correos (permite búsquedas en SQL sin exponer el correo)
function hashEmail(email) {
  if (!email) return '';
  const normalized = String(email).trim().toLowerCase();
  return crypto.createHmac('sha256', SECRET).update(normalized).digest('hex');
}

// 2. Firma digital HMAC-SHA256 para validar integridad de datos
function signPayload(payloadObj) {
  const dataStr = JSON.stringify(payloadObj);
  return crypto.createHmac('sha256', SECRET).update(dataStr).digest('hex');
}

// 3. Cifrado y descifrado reversible AES-256-GCM (formato "iv:authTag:ciphertext")
// Se usa tanto para contraseñas como para materiales_json
function encryptField(plainText) {
  if (plainText === null || plainText === undefined) return null;
  const text = typeof plainText === 'string' ? plainText : JSON.stringify(plainText);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', AES_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('hex')}`;
}

function decryptField(cipherText) {
  if (!cipherText || !cipherText.includes(':')) return cipherText;
  const parts = cipherText.split(':');
  if (parts.length !== 3) return cipherText;
  try {
    const [ivHex, authTagHex, dataHex] = parts;
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      AES_KEY,
      Buffer.from(ivHex, 'hex')
    );
    decipher.setAuthTag(Buffer.from(authTagHex, 'hex'));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(dataHex, 'hex')),
      decipher.final()
    ]);
    return decrypted.toString('utf8');
  } catch {
    return cipherText;
  }
}

// Verificación de contraseña cifrada con AES-256-GCM
function verifyEncryptedPassword(inputPassword, storedEncrypted) {
  if (!storedEncrypted || !inputPassword) return false;
  const decrypted = decryptField(storedEncrypted);
  const inputBuf = Buffer.from(String(inputPassword), 'utf8');
  const storedBuf = Buffer.from(String(decrypted), 'utf8');
  if (inputBuf.length !== storedBuf.length) return false;
  return crypto.timingSafeEqual(inputBuf, storedBuf);
}

// ================= AUTH =================
app.post('/api/auth/login', async (req, res) => {
  const { correo, password } = req.body;
  try {
    const correoHasheado = hashEmail(correo);
    const result = await pool.query(
      'SELECT id_usuario AS "idUsuario", nombre, correo, password, rol FROM usuarios WHERE correo = $1',
      [correoHasheado]
    );
    const u = result.rows[0];
    if (!u || !verifyEncryptedPassword(password, u.password)) {
      return res.status(401).json({ error: 'Correo o contraseña incorrectos' });
    }
    const userData = {
      idUsuario: u.idUsuario,
      nombre: u.nombre,
      correo: correo.trim().toLowerCase(),
      rol: u.rol
    };
    res.json({ ...userData, firma: signPayload(userData) });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/registro', async (req, res) => {
  const { nombre, correo, password } = req.body;
  try {
    const correoHasheado = hashEmail(correo);
    const existe = await pool.query('SELECT 1 FROM usuarios WHERE correo = $1', [correoHasheado]);
    if (existe.rows.length > 0) {
      return res.status(409).json({ error: 'El correo ya está registrado' });
    }
    const passwordCifrado = encryptField(password);
    const result = await pool.query(
      `INSERT INTO usuarios (nombre, correo, password, rol)
       VALUES ($1, $2, $3, 'CLIENTE')
       RETURNING id_usuario AS "idUsuario", nombre, rol`,
      [nombre, correoHasheado, passwordCifrado]
    );
    const created = {
      ...result.rows[0],
      correo: correo.trim().toLowerCase()
    };
    res.status(201).json({ ...created, firma: signPayload(created) });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ================= AMIGURUMIS (GET, POST, PUT, DELETE) =================
app.get('/api/amigurumis', async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id_amigurumi AS "idAmigurumi", nombre, descripcion, precio,
              imagen_url AS "imagenUrl", categoria, fecha_creacion AS "fechaCreacion"
       FROM amigurumis ORDER BY id_amigurumi`
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/amigurumis', async (req, res) => {
  if (req.header('X-Rol') !== 'ADMIN') return res.status(403).send('Solo ADMIN puede crear');
  const { nombre, descripcion, precio, imagenUrl, categoria } = req.body;
  try {
    const result = await pool.query(
      `INSERT INTO amigurumis (nombre, descripcion, precio, imagen_url, categoria)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id_amigurumi AS "idAmigurumi", nombre, descripcion, precio,
                 imagen_url AS "imagenUrl", categoria, fecha_creacion AS "fechaCreacion"`,
      [nombre, descripcion, precio, imagenUrl, categoria]
    );
    res.status(201).json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/amigurumis/:id', async (req, res) => {
  if (req.header('X-Rol') !== 'ADMIN') return res.status(403).send('Solo ADMIN puede editar');
  const { nombre, descripcion, precio, imagenUrl, categoria } = req.body;
  try {
    const result = await pool.query(
      `UPDATE amigurumis
       SET nombre=$1, descripcion=$2, precio=$3, imagen_url=$4, categoria=$5
       WHERE id_amigurumi=$6
       RETURNING id_amigurumi AS "idAmigurumi", nombre, descripcion, precio,
                 imagen_url AS "imagenUrl", categoria, fecha_creacion AS "fechaCreacion"`,
      [nombre, descripcion, precio, imagenUrl, categoria, req.params.id]
    );
    if (result.rows.length === 0) return res.status(404).end();
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/amigurumis/:id', async (req, res) => {
  if (req.header('X-Rol') !== 'ADMIN') return res.status(403).send('Solo ADMIN puede eliminar');
  try {
    const result = await pool.query('DELETE FROM amigurumis WHERE id_amigurumi=$1', [req.params.id]);
    if (result.rowCount === 0) return res.status(404).end();
    res.status(204).end();
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ================= CÁLCULOS DE COSTOS (CIFRADO EN materiales_json) =================
app.get('/api/calculos', async (req, res) => {
  if (req.header('X-Rol') !== 'ADMIN') return res.status(403).send('Acceso restringido a ADMIN');
  try {
    const result = await pool.query(
      `SELECT id_calculo AS "idCalculo", nombre_proyecto AS "nombreProyecto",
              horas_trabajo AS "horasTrabajo", costo_hora AS "costoHora",
              margen_ganancia AS "margenGanancia", costo_materiales AS "costoMateriales",
              precio_final AS "precioFinal", materiales_json AS "materialesJson",
              fecha_creacion AS "fechaCreacion"
       FROM calculos_costos ORDER BY id_calculo`
    );
    const rows = result.rows.map((r) => ({
      ...r,
      materialesJson: decryptField(r.materialesJson)
    }));
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/calculos', async (req, res) => {
  if (req.header('X-Rol') !== 'ADMIN') return res.status(403).send('Acceso restringido a ADMIN');
  const { nombreProyecto, horasTrabajo, costoHora, margenGanancia, costoMateriales, precioFinal, materialesJson } = req.body;
  const cifrado = encryptField(materialesJson);
  try {
    const result = await pool.query(
      `INSERT INTO calculos_costos
       (nombre_proyecto, horas_trabajo, costo_hora, margen_ganancia, costo_materiales, precio_final, materiales_json)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       RETURNING id_calculo AS "idCalculo", nombre_proyecto AS "nombreProyecto",
                 horas_trabajo AS "horasTrabajo", costo_hora AS "costoHora",
                 margen_ganancia AS "margenGanancia", costo_materiales AS "costoMateriales",
                 precio_final AS "precioFinal", materiales_json AS "materialesJson",
                 fecha_creacion AS "fechaCreacion"`,
      [nombreProyecto, horasTrabajo, costoHora, margenGanancia, costoMateriales, precioFinal, cifrado]
    );
    const item = { ...result.rows[0], materialesJson: decryptField(result.rows[0].materialesJson) };
    res.status(201).json({ ...item, firma: signPayload(item) });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Importar registros desde archivo .json hacia la base de datos en Neon
app.post('/api/calculos/importar', async (req, res) => {
  if (req.header('X-Rol') !== 'ADMIN') return res.status(403).send('Acceso restringido a ADMIN');

  let registros = [];
  if (Array.isArray(req.body)) {
    registros = req.body;
  } else if (Array.isArray(req.body?.calculos)) {
    registros = req.body.calculos;
  } else if (req.body && typeof req.body === 'object') {
    registros = [req.body];
  }

  if (registros.length === 0) {
    return res.status(400).json({ error: 'El archivo JSON no contiene registros válidos.' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const insertados = [];

    for (const item of registros) {
      const nombreProyecto = item.nombreProyecto ?? item.nombre_proyecto ?? 'Proyecto importado';
      const horasTrabajo = Number(item.horasTrabajo ?? item.horas_trabajo ?? 0) || 0;
      const costoHora = Number(item.costoHora ?? item.costo_hora ?? 0) || 0;
      const margenGanancia = Number(item.margenGanancia ?? item.margen_ganancia ?? 0) || 0;
      const costoMateriales = Number(item.costoMateriales ?? item.costo_materiales ?? 0) || 0;
      const calculado = (horasTrabajo * costoHora + costoMateriales) * (1 + margenGanancia / 100);
      const precioFinal = Number(item.precioFinal ?? item.precio_final ?? calculado.toFixed(2)) || 0;
      const rawMateriales = item.materialesJson ?? item.materiales_json ?? '[]';
      const cifrado = encryptField(rawMateriales);

      const result = await client.query(
        `INSERT INTO calculos_costos
         (nombre_proyecto, horas_trabajo, costo_hora, margen_ganancia, costo_materiales, precio_final, materiales_json)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id_calculo AS "idCalculo", nombre_proyecto AS "nombreProyecto",
                   horas_trabajo AS "horasTrabajo", costo_hora AS "costoHora",
                   margen_ganancia AS "margenGanancia", costo_materiales AS "costoMateriales",
                   precio_final AS "precioFinal", fecha_creacion AS "fechaCreacion"`,
        [nombreProyecto, horasTrabajo, costoHora, margenGanancia, costoMateriales, precioFinal, cifrado]
      );

      insertados.push({
        ...result.rows[0],
        materialesJson: decryptField(cifrado)
      });
    }

    await client.query('COMMIT');
    res.status(201).json({
      mensaje: `Se importaron ${insertados.length} registro(s) a Neon desde el archivo JSON.`,
      insertados,
      firma: signPayload(insertados)
    });
  } catch (err) {
    await client.query('ROLLBACK');
    res.status(500).json({ error: err.message });
  } finally {
    client.release();
  }
});

app.put('/api/calculos/:id', async (req, res) => {
  if (req.header('X-Rol') !== 'ADMIN') return res.status(403).send('Acceso restringido a ADMIN');
  const { nombreProyecto, horasTrabajo, costoHora, margenGanancia, costoMateriales, precioFinal, materialesJson } = req.body;
  const cifrado = encryptField(materialesJson);
  try {
    const result = await pool.query(
      `UPDATE calculos_costos
       SET nombre_proyecto=$1, horas_trabajo=$2, costo_hora=$3, margen_ganancia=$4,
           costo_materiales=$5, precio_final=$6, materiales_json=$7
       WHERE id_calculo=$8
       RETURNING id_calculo AS "idCalculo", nombre_proyecto AS "nombreProyecto",
                 horas_trabajo AS "horasTrabajo", costo_hora AS "costoHora",
                 margen_ganancia AS "margenGanancia", costo_materiales AS "costoMateriales",
                 precio_final AS "precioFinal", materiales_json AS "materialesJson",
                 fecha_creacion AS "fechaCreacion"`,
      [nombreProyecto, horasTrabajo, costoHora, margenGanancia, costoMateriales, precioFinal, cifrado, req.params.id]
    );
    if (result.rows.length === 0) return res.status(404).end();
    const item = { ...result.rows[0], materialesJson: decryptField(result.rows[0].materialesJson) };
    res.json({ ...item, firma: signPayload(item) });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/calculos/:id', async (req, res) => {
  if (req.header('X-Rol') !== 'ADMIN') return res.status(403).send('Acceso restringido a ADMIN');
  try {
    const result = await pool.query('DELETE FROM calculos_costos WHERE id_calculo=$1', [req.params.id]);
    if (result.rowCount === 0) return res.status(404).end();
    res.status(204).end();
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

const PORT = process.env.PORT || 8080;
app.listen(PORT, () => {
  console.log(`Servidor SJ Amigurumis corriendo en http://localhost:${PORT}`);
});