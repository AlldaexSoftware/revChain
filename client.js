// test_client.js
// Node 18+ (fetch nativo). Hashea con bcryptjs para compatibilidad ($2a$...).
const bcrypt = require('bcryptjs');

// ====== Config ======
const BASE_URL = process.env.API_BASE_URL || 'http://localhost:3021';
const BCRYPT_ROUNDS = parseInt(process.env.BCRYPT_ROUNDS || '10', 10);
const API_TOKEN = process.env.API_TOKEN || 'eyJ1c2VyX2lkIjoxMjM0LCJyb2xlIjoiYWRtaW4iLCJleHAiOjE3MjY3MTYwMDB9.';

// ====== Helpers ======
function isBcryptHash(str) {
  return typeof str === 'string' && /^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(str);
}

async function ensureBcrypt(passwordOrHash) {
  if (isBcryptHash(passwordOrHash)) return passwordOrHash; // ya viene cifrada
  const salt = await bcrypt.genSalt(BCRYPT_ROUNDS);         // p.ej. 10
  return bcrypt.hash(String(passwordOrHash), salt);
}

function authHeaders(extra = {}) {
  return {
    'Content-Type': 'application/json',
    'Authorization': `Bearer ${API_TOKEN}`,
    ...extra,
  };
}

async function postUser(payload) {
  const url = `${BASE_URL}/api/users`;
  const res = await fetch(url, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`POST /api/users -> ${res.status}: ${JSON.stringify(data)}`);
  return data;
}

async function putMembershipByDni(dni, planExpires) {
  const url = `${BASE_URL}/api/users/${encodeURIComponent(dni)}/membership`;
  const res = await fetch(url, {
    method: 'PUT',
    headers: authHeaders(),
    body: JSON.stringify({ planExpires }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`PUT /api/users/:dni/membership -> ${res.status}: ${JSON.stringify(data)}`);
  return data;
}

// ====== Demo end-to-end ======
(async () => {
  try {
    // 1) Datos del usuario a crear (POST /api/users)
    //    Tu API exige que "password" venga YA cifrada con bcrypt.
    const plainPassword = 'demo1234'; // si ya tienes hash, colócalo en "password" y se respetará
    const passwordHash = await ensureBcrypt(plainPassword);

    const userPayload = {
      username: 'usuario_demos',
      fullName: 'Usuario Demo',
      dni: '9001234561',                 // <- se usa luego para el PUT
      email: 'demo@example.cosm',
      password: passwordHash,           // <- IMPORTANTE: hash bcrypt
      planExpires: '2026-12-31',        // YYYY-MM-DD
    };

    console.log('Creando usuario (POST /api/users)...');
    const postResp = await postUser(userPayload);
    console.log('✔ POST OK:', postResp);

    // 2) Actualizar solo la fecha por DNI (PUT /api/users/:dni/membership)
    const nuevaFecha = '2027-01-31';    // YYYY-MM-DD
    console.log(`Actualizando membresía por DNI (PUT /api/users/${userPayload.dni}/membership)...`);
    const putResp = await putMembershipByDni(userPayload.dni, nuevaFecha);
    console.log('✔ PUT OK:', putResp);

    console.log('✅ Prueba completa');
  } catch (err) {
    console.error('❌ Error en prueba:', err.message);
    process.exitCode = 1;
  }
})();