const express = require('express');
const path = require('path');
const fs = require('fs-extra');
const multer = require('multer');
const session = require('express-session');
const { PDFDocument, StandardFonts, rgb } = require('pdf-lib');
const OpenTimestamps = require('opentimestamps');
const crypto = require('crypto');
const QRCode = require('qrcode');
const bcrypt = require('bcrypt');

const app = express();

// Rutas absolutas y carpetas requeridas
const ROOT_DIR = __dirname;
const STATIC_DIR = path.join(ROOT_DIR, 'static');
const VIEWS_DIR = path.join(ROOT_DIR, 'views');
const UPLOADS_DIR = path.join(ROOT_DIR, 'uploads');
const OUTS_DIR = path.join(ROOT_DIR, 'outs');

fs.ensureDirSync(UPLOADS_DIR);
fs.ensureDirSync(OUTS_DIR);

// Multer: límites y validación
const pdfFileFilter = (req, file, cb) => {
  if (file.mimetype === 'application/pdf') return cb(null, true);
  return cb(new Error('Solo se permiten archivos PDF'));
};
const upload = multer({
  dest: UPLOADS_DIR,
  limits: { fileSize: 20 * 1024 * 1024 }, // 20MB
  fileFilter: pdfFileFilter,
});
const uploadVerify = multer({
  dest: UPLOADS_DIR,
  limits: { fileSize: 20 * 1024 * 1024 },
});

// Base de datos sencilla en JSON
const dbFile = path.join(ROOT_DIR, 'db.json');
let db = fs.existsSync(dbFile) ? fs.readJsonSync(dbFile) : { users: [] };

// Migración ligera: cc -> username, membershipUntil -> planExpires
(async () => {
  let changed = false;
  db.users = (db.users || []).map(u => {
    const nu = { ...u };
    if (!nu.username && nu.cc) { nu.username = nu.cc; changed = true; }
    if (!nu.planExpires && nu.membershipUntil) { nu.planExpires = nu.membershipUntil; changed = true; }
    return nu;
  });
  if (changed) {
    try { await fs.writeJson(dbFile, db, { spaces: 2 }); } catch {}
  }
})();

// Configuración de sesión
app.set('trust proxy', 1);
app.use(session({
  secret: process.env.SESSION_SECRET || 'change-this-in-production',
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 1000 * 60 * 60 * 12, // 12h
  },
}));

// Express y EJS
app.set('view engine', 'ejs');
app.set('views', VIEWS_DIR);
app.use(express.static(STATIC_DIR));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

// ====================== Seguridad API básica ======================
const API_TOKEN = process.env.API_TOKEN || 'eyJ1c2VyX2lkIjoxMjM0LCJyb2xlIjoiYWRtaW4iLCJleHAiOjE3MjY3MTYwMDB9.';
function getBearerToken(req) {
  const auth = req.get('authorization') || '';
  return auth.startsWith('Bearer ') ? auth.slice(7) : (req.query.token || req.body?.token);
}
function hasValidApiToken(req) {
  return getBearerToken(req) === API_TOKEN;
}
function apiAuth(req, res, next) {
  if (!hasValidApiToken(req)) {
    return res.status(401).json({ ok: false, error: 'No autorizado' });
  }
  next();
}

// ====================== Membresía: helpers ======================
function isValidDateInputYYYYMMDD(s) {
  return typeof s === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(s);
}
function endOfDayLocalFromYYYYMMDD(s) {
  const [Y, M, D] = s.split('-').map(Number);
  return new Date(Y, M - 1, D, 23, 59, 59, 999);
}
function getPlanExpiry(user) {
  return user?.planExpires || user?.membershipUntil || null;
}
function isMembershipActive(user) {
  if (!user) return false;
  const uname = user.username || user.cc;
  if (uname === 'admin') return true; // admin exento
  const until = getPlanExpiry(user);
  if (!isValidDateInputYYYYMMDD(until)) return false;
  const end = endOfDayLocalFromYYYYMMDD(until);
  return Date.now() <= end.getTime();
}

// Aceptar prefijos bcrypt comunes: $2a$, $2b$, $2y$, $2x$
function isBcryptHash(s) {
  return typeof s === 'string' && /^\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(s);
}
// Normalizar $2y$/$2x$ a $2b$ para compatibilidad con bcrypt de Node
function normalizeBcryptHash(hash) {
  if (typeof hash !== 'string') return hash;
  return hash.replace(/^\$2y\$/, '$2b$').replace(/^\$2x\$/, '$2b$');
}

// ====================== Middlewares de auth ======================
function requireLogin(req, res, next) {
  const uname = req.session?.username || req.session?.cc;
  if (!uname) {
    return res.redirect('/login?error=Debes iniciar sesión.');
  }
  const user = (db.users || []).find(u => (u.username === uname) || (u.cc === uname));
  if (!user) {
    req.session.destroy(() => {});
    return res.redirect('/login?error=Tu usuario no existe.');
  }
  if ((user.username || user.cc) !== 'admin' && !isMembershipActive(user)) {
    req.session.destroy(() => {});
    return res.redirect('/login?error=Tu membresía ha expirado.');
  }
  next();
}
function requireAdmin(req, res, next) {
  const uname = req.session?.username || req.session?.cc;
  if (uname === 'admin' || hasValidApiToken(req)) return next();
  res.status(403).send('Acceso denegado');
}

// ====================== API JSON ======================
// Crear usuario (API)
// Espera body JSON con: username, fullName, dni, email, password (hash bcrypt), planExpires
app.post('/api/users', apiAuth, async (req, res) => {
  try {
    const { username, fullName, dni, email, password, planExpires } = req.body || {};
    if (!username || !fullName || !dni || !email || !password || !planExpires) {
      return res.status(400).json({ ok: false, error: 'Todos los campos son requeridos.' });
    }
    if (!isValidDateInputYYYYMMDD(planExpires)) {
      return res.status(400).json({ ok: false, error: 'Fecha de expiración inválida. Use YYYY-MM-DD.' });
    }
    const existsUsername = (db.users || []).some(u => (u.username || u.cc) === username);
    const existsDni = (db.users || []).some(u => u.dni === dni);
    const existsEmail = (db.users || []).some(u => u.email === email);
    if (existsUsername) return res.status(409).json({ ok: false, error: 'El nombre de usuario ya existe.' });
    if (existsDni) return res.status(409).json({ ok: false, error: 'El DNI ya existe.' });
    if (existsEmail) return res.status(409).json({ ok: false, error: 'El correo ya existe.' });

    // La contraseña debe venir con hash bcrypt desde el cliente
    if (!isBcryptHash(password)) {
      return res.status(400).json({ ok: false, error: 'La contraseña debe venir cifrada con bcrypt.' });
    }

    // Normalizar hashes $2y / $2x a $2b antes de guardar para evitar problemas al comparar
    const passwordToStore = normalizeBcryptHash(password);

    const user = { username, fullName, dni, email, password: passwordToStore, planExpires };
    db.users.push(user);
    await fs.writeJson(dbFile, db, { spaces: 2 });

    return res.status(201).json({
      ok: true,
      user: { username, fullName, dni, email, planExpires }
    });
  } catch (e) {
    console.error('POST /api/users error:', e);
    return res.status(500).json({ ok: false, error: 'Error interno' });
  }
});

// Actualizar fecha de membresía por DNI (API)
app.put('/api/users/:dni/membership', apiAuth, async (req, res) => {
  try {
    const { dni } = req.params;
    const { planExpires } = req.body || {};
    if (!planExpires) {
      return res.status(400).json({ ok: false, error: 'planExpires requerido.' });
    }
    if (!isValidDateInputYYYYMMDD(planExpires)) {
      return res.status(400).json({ ok: false, error: 'Fecha inválida. Use YYYY-MM-DD.' });
    }
    const user = (db.users || []).find(u => u.dni === dni);
    if (!user) {
      return res.status(404).json({ ok: false, error: 'Usuario no encontrado.' });
    }
    user.planExpires = planExpires;
    user.membershipUntil = planExpires; // compat
    await fs.writeJson(dbFile, db, { spaces: 2 });
    return res.json({ ok: true, user: { username: user.username || user.cc, dni: user.dni, planExpires: user.planExpires } });
  } catch (e) {
    console.error('PUT /api/users/:dni/membership error:', e);
    return res.status(500).json({ ok: false, error: 'Error interno' });
  }
});

// ====================== Vistas de administración ======================
app.get('/admin/users', requireAdmin, (req, res) => {
  res.render('users', { users: db.users || [], error: null });
});

// Crear usuario (vista admin)
app.post('/admin/users/create', requireAdmin, async (req, res) => {
  const { username, fullName, dni, email, password, planExpires } = req.body;
  if (!username || !fullName || !dni || !email || !password || !planExpires) {
    return res.render('users', { users: db.users || [], error: 'Todos los campos son requeridos.' });
  }
  if (!isValidDateInputYYYYMMDD(planExpires)) {
    return res.render('users', { users: db.users || [], error: 'Fecha de expiración inválida. Use YYYY-MM-DD.' });
  }
  const existsUsername = (db.users || []).some(u => (u.username || u.cc) === username);
  const existsDni = (db.users || []).some(u => u.dni === dni);
  const existsEmail = (db.users || []).some(u => u.email === email);
  if (existsUsername) return res.render('users', { users: db.users || [], error: 'El nombre de usuario ya existe.' });
  if (existsDni) return res.render('users', { users: db.users || [], error: 'El DNI ya existe.' });
  if (existsEmail) return res.render('users', { users: db.users || [], error: 'El correo ya existe.' });

  // Si vino como hash bcrypt ($2a/$2b/$2y/$2x) lo normalizamos y guardamos
  let passwordToStore = password;
  if (isBcryptHash(password)) {
    passwordToStore = normalizeBcryptHash(password);
  } else {
    // Hash en servidor para usuarios creados desde el panel (si vino en texto)
    try {
      passwordToStore = await bcrypt.hash(password, 10);
    } catch (e) {
      return res.render('users', { users: db.users || [], error: 'No se pudo cifrar la contraseña.' });
    }
  }

  db.users.push({ username, fullName, dni, email, password: passwordToStore, planExpires });
  await fs.writeJson(dbFile, db, { spaces: 2 });
  res.redirect('/admin/users');
});

// Eliminar usuario (solo admin)
app.post('/admin/users/delete', requireAdmin, async (req, res) => {
  const { username } = req.body;
  db.users = (db.users || []).filter(u => (u.username || u.cc) !== username);
  await fs.writeJson(dbFile, db, { spaces: 2 });
  res.redirect('/admin/users');
});

// Cambiar contraseña (solo admin)
app.post('/admin/users/password', requireAdmin, async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.render('users', { users: db.users || [], error: 'Usuario y nueva contraseña requeridos.' });
  }
  const user = (db.users || []).find(u => (u.username || u.cc) === username);
  if (!user) {
    return res.render('users', { users: db.users || [], error: 'Usuario no encontrado.' });
  }
  try {
    user.password = await bcrypt.hash(password, 10);
  } catch (e) {
    return res.render('users', { users: db.users || [], error: 'No se pudo cifrar la contraseña.' });
  }
  await fs.writeJson(dbFile, db, { spaces: 2 });
  res.redirect('/admin/users');
});

// Actualizar expiración de plan (solo admin)
app.post('/admin/users/membership', requireAdmin, async (req, res) => {
  const { username, planExpires } = req.body;
  if (!username || !planExpires) {
    return res.render('users', { users: db.users || [], error: 'Usuario y fecha de expiración requeridos.' });
  }
  if (!isValidDateInputYYYYMMDD(planExpires)) {
    return res.render('users', { users: db.users || [], error: 'Fecha de expiración inválida. Use YYYY-MM-DD.' });
  }
  const user = (db.users || []).find(u => (u.username || u.cc) === username);
  if (!user) {
    return res.render('users', { users: db.users || [], error: 'Usuario no encontrado.' });
  }
  user.planExpires = planExpires;
  user.membershipUntil = planExpires; // compat
  await fs.writeJson(dbFile, db, { spaces: 2 });
  res.redirect('/admin/users');
});

// ====================== Rutas de autenticación ======================
app.get('/login', (req, res) => {
  const error = req.query.error || null;
  res.render('login', { error });
});

app.post('/login', async (req, res) => {
  const usernameInput = (req.body.username || req.body.cc || '').trim();
  const { password } = req.body;
  const user = (db.users || []).find(u =>
    (u.username === usernameInput || u.cc === usernameInput)
  );
  if (!user) {
    return res.render('login', { error: 'Credenciales inválidas' });
  }

  const stored = user.password || '';
  let ok = false;

  if (isBcryptHash(stored)) {
    try {
      // Normalizar prefijos incompatibles antes de comparar
      const storedNorm = normalizeBcryptHash(stored);
      ok = await bcrypt.compare(password, storedNorm);
      // si el hash original era $2y/$2x y la comparación funcionó, actualizar en DB al hash normalizado
      if (ok && storedNorm !== stored) {
        user.password = storedNorm;
        await fs.writeJson(dbFile, db, { spaces: 2 });
      }
    } catch (e) {
      ok = false;
    }
  } else {
    // Soporte legado: password plano en DB
    ok = stored === password;
    if (ok) {
      try {
        user.password = await bcrypt.hash(password, 10); // migración automática
        await fs.writeJson(dbFile, db, { spaces: 2 });
      } catch {}
    }
  }

  if (!ok) {
    return res.render('login', { error: 'Credenciales inválidas' });
  }

  if ((user.username || user.cc) !== 'admin' && !isMembershipActive(user)) {
    return res.render('login', { error: 'Tu membresía ha expirado.' });
  }

  const uname = user.username || user.cc;
  req.session.username = uname;
  req.session.cc = uname; // compat con vistas/rutas existentes

  db[uname] = db[uname] || [];
  await fs.writeJson(dbFile, db, { spaces: 2 });

  if (uname === 'admin') {
    return res.redirect('/admin/users');
  }
  return res.redirect('/dashboard');
});

// ====================== Resto de rutas de app ======================
// Descarga de archivos (autorización y saneo)
app.get('/download/:cc/:filename', requireLogin, (req, res) => {
  const { cc, filename } = req.params;
  if (req.session.cc !== cc && req.session.cc !== 'admin') {
    return res.status(403).send('Acceso denegado');
  }
  const safeName = path.basename(filename);
  const filePath = path.join(OUTS_DIR, cc, safeName);
  if (fs.existsSync(filePath)) {
    return res.download(filePath);
  } else {
    return res.status(404).send('Archivo no encontrado');
  }
});

// Dashboard
app.get('/dashboard', requireLogin, (req, res) => {
  const userKey = req.session.username || req.session.cc;
  const files = db[userKey] || [];
  res.render('dashboard', { cc: userKey, files, error: null });
});

// Crear nueva encriptación
app.post('/create', requireLogin, upload.fields([
  { name: 'pdf1', maxCount: 1 },
  { name: 'pdf2', maxCount: 1 },
]), async (req, res) => {
  console.log('Datos del formulario:', req.body);
  console.log('Archivos recibidos:', req.files);

  const userKey = req.session.username || req.session.cc;
  const {
    song_title = '',
    author_name = '',
    author_role = '',
    author_percentage = '',
    genre = '',
    version = '',
    duration = '',
    composition_date = ''
  } = req.body;

  const outDir = path.join(OUTS_DIR, userKey);
  await fs.ensureDir(outDir);

  const tempPaths = [
    req.files?.pdf1?.[0]?.path,
    req.files?.pdf2?.[0]?.path
  ].filter(Boolean);

  try {
    // 1) Cargar plantilla y modificar
    const templatePath = path.join(STATIC_DIR, 'Template.pdf');
    const templateBytes = await fs.readFile(templatePath);
    const pdfDoc = await PDFDocument.load(templateBytes);
    const page = pdfDoc.getPage(0);
    const font = await pdfDoc.embedFont(StandardFonts.HelveticaBold);

    page.drawText(author_name, { x: 176, y: 280, size: 34, font, color: rgb(0, 0, 0), maxWidth: 900 });
    page.drawText(song_title, { x: 435, y: 235, size: 14, font, color: rgb(0, 0, 0), maxWidth: 300 });

    // --- QR ---
    try {
      const qrSongTitle = (song_title || '').trim().replace(/\s+/g, '-');
      const qrUrl = `https://rgml.org/pdfs/${qrSongTitle}`;
      const qrDataUrl = await QRCode.toDataURL(qrUrl, { margin: 1, width: 180 });
      const qrImageBytes = qrDataUrl.split(',')[1];
      const qrImageBuffer = Buffer.from(qrImageBytes, 'base64');
      const qrImage = await pdfDoc.embedPng(qrImageBuffer);
      page.drawImage(qrImage, { x: 539, y: 50, width: 50, height: 50 });
    } catch (e) {
      console.warn('No se pudo generar/insertar QR:', e.message);
    }
    // --- FIN QR ---

    // 2) Construir PDF final
    const finalPdf = await PDFDocument.create();
    const [tplPage] = await finalPdf.copyPages(pdfDoc, [0]);
    finalPdf.addPage(tplPage);

    // 3) Agregar pdf1/pdf2
    if (req.files?.pdf1) {
      const b1 = await fs.readFile(req.files.pdf1[0].path);
      const up1 = await PDFDocument.load(b1);
      const p1 = await finalPdf.copyPages(up1, up1.getPageIndices());
      p1.forEach(p => finalPdf.addPage(p));
    }
    if (req.files?.pdf2) {
      const b2 = await fs.readFile(req.files.pdf2[0].path);
      const up2 = await PDFDocument.load(b2);
      const p2 = await finalPdf.copyPages(up2, up2.getPageIndices());
      p2.forEach(p => finalPdf.addPage(p));
    }

    // 4) Guardar PDF final
    const cleanTitleRaw = (song_title || '').replace(/[^a-zA-Z0-9_\-]/g, '_') || 'documento';
    let filename = `${cleanTitleRaw}.pdf`;
    let pdfPath = path.join(outDir, filename);
    if (await fs.pathExists(pdfPath)) {
      const stamp = Date.now();
      filename = `${cleanTitleRaw}_${stamp}.pdf`;
      pdfPath = path.join(outDir, filename);
    }
    const pdfBytes = await finalPdf.save();
    await fs.writeFile(pdfPath, pdfBytes);

    // 5) SHA256
    const pdfBuffer = await fs.readFile(pdfPath);
    const sha256 = crypto.createHash('sha256').update(pdfBuffer).digest('hex');

    // 6) Fecha registro
    const fechaRegistro = new Date().toLocaleString('es-CO', { timeZone: 'America/Bogota' });

    // 7) Escribir SHA/fecha en página 1
    const pdfDocWithSha = await PDFDocument.load(pdfBuffer);
    const pageWithSha = pdfDocWithSha.getPage(0);
    const fontSha = await pdfDocWithSha.embedFont(StandardFonts.HelveticaBold);
    pageWithSha.drawText(`${fechaRegistro}`, { x: 269, y: 215, size: 14, font: fontSha, color: rgb(0, 0, 0), maxWidth: 300 });
    pageWithSha.drawText(`${sha256}`, { x: 143, y: 177, size: 14, font: fontSha, color: rgb(0, 0, 0), maxWidth: 300 });
    const pdfBytesWithSha = await pdfDocWithSha.save();
    await fs.writeFile(pdfPath, pdfBytesWithSha);

    // 8) OTS
    const otsPath = `${pdfPath}.ots`;
    try {
      const pdfBufferFinal = await fs.readFile(pdfPath);
      const detached = OpenTimestamps.DetachedTimestampFile.fromBytes(
        new OpenTimestamps.Ops.OpSHA256(),
        pdfBufferFinal
      );
      await OpenTimestamps.stamp(detached);
      const otsBuffer = detached.serializeToBytes();
      await fs.writeFile(otsPath, otsBuffer);

      db[userKey] = db[userKey] || [];
      db[userKey].push({
        original: filename,
        ots: path.basename(otsPath),
        createdAt: new Date().toISOString(),
        sha256,
        fechaRegistro,
        author_name,
        author_role,
        author_percentage,
        genre,
        version,
        duration,
        composition_date
      });
      await fs.writeJson(dbFile, db, { spaces: 2 });

      return res.redirect('/dashboard');
    } catch (err) {
      console.error(err);
      return res.render('dashboard', {
        cc: userKey,
        files: db[userKey] || [],
        error: 'Error al sellar el archivo con OTS.',
      });
    }
  } catch (err) {
    console.error('Error en /create:', err);
    return res.render('dashboard', {
      cc: userKey,
      files: db[userKey] || [],
      error: 'Ocurrió un error al procesar la solicitud.',
    });
  } finally {
    await Promise.allSettled(tempPaths.map(p => fs.remove(p)));
  }
});

// Verificar timestamp
app.get('/verify', requireLogin, (req, res) => {
  const userKey = req.session.username || req.session.cc;
  res.render('verify', { cc: userKey, files: db[userKey] || [], info: null });
});

app.post('/verify', requireLogin, uploadVerify.fields([
  { name: 'orig', maxCount: 1 },
  { name: 'ots', maxCount: 1 },
]), async (req, res) => {
  const userKey = req.session.username || req.session.cc;
  let otsFile = null;
  const tempPaths = [];

  if (req.body.existing) {
    const rec = (db[userKey] || []).find(r => r.original === req.body.existing);
    if (rec) otsFile = path.join(OUTS_DIR, userKey, rec.ots);
  } else if (req.files?.ots) {
    otsFile = req.files.ots[0].path;
    tempPaths.push(otsFile);
  }

  if (!otsFile) {
    return res.render('verify', {
      cc: userKey,
      files: db[userKey] || [],
      info: 'Archivo OTS no encontrado.',
    });
  }

  try {
    const otsBuffer = await fs.readFile(otsFile);
    const detached = OpenTimestamps.DetachedTimestampFile.deserialize(otsBuffer);
    const infoResult = OpenTimestamps.info(detached);
    const infoString = typeof infoResult === 'string' ? infoResult : JSON.stringify(infoResult, null, 2);

    return res.render('verify', {
      cc: userKey,
      files: db[userKey] || [],
      info: infoString,
    });
  } catch (err) {
    console.error('Error al leer/verificar OTS:', err);
    return res.render('verify', {
      cc: userKey,
      files: db[userKey] || [],
      info: 'Error al leer el archivo OTS.',
    });
  } finally {
    await Promise.allSettled(tempPaths.map(p => fs.remove(p)));
  }
});

app.get('/logout', requireLogin, (req, res) => {
  req.session.destroy(err => {
    if (err) {
      console.error('Error al cerrar sesión:', err);
      return res.status(500).send('Error al cerrar sesión');
    }
    res.clearCookie('connect.sid');
    res.redirect('/login');
  });
});
app.get('/', (req, res) => {
  res.redirect('/login');
});

const PORT = process.env.PORT || 3021;
app.listen(PORT, () => console.log(`Servidor corriendo en http://localhost:${PORT}`));