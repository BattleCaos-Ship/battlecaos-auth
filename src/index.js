import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import { createRedis } from './redis.js';
import { createMongo } from './mongo.js';
import { log } from './logger.js';
import { verifyGoogleToken } from './auth/google.js';
import { signToken, verifyToken } from './auth/jwt.js';
import { validarRegistro, crearUsuario, autenticarUsuario } from './auth/local.js';
import { register, httpDuration, loginSuccessTotal, loginFailedTotal } from './metrics.js';
import { httpMetricsMiddleware } from './httpMetricsMiddleware.js';

const PORT   = process.env.AUTH_PORT    ?? 3001;
const ORIGIN = process.env.CLIENT_ORIGIN ?? 'http://localhost:5173';

const app   = express();
const redis = createRedis();

await redis.connect();

// Mongo: almacén DURABLE de cuentas (Fase 2). Si no está disponible se sigue con el camino
// legado en Redis (con aviso claro) para no bloquear el desarrollo local sin Mongo.
let usuarios = null;
try {
  ({ usuarios } = await createMongo());
} catch (err) {
  log.warn('MONGO NO DISPONIBLE — las cuentas usarán Redis (VOLÁTIL, solo dev). ' +
           `Arranca Mongo o define MONGO_URL. (${err.message})`);
}
const deps = { usuarios, redis };

app.use(helmet());
app.use(cors({ origin: ORIGIN }));
app.use(express.json());
app.use(httpMetricsMiddleware(httpDuration));

app.get('/metrics', async (_req, res) => {
  res.set('Content-Type', register.contentType);
  res.end(await register.metrics());
});

// DOMF101 — Verificar Google idToken y emitir JWT propio
app.post('/auth/google', async (req, res) => {
  const { idToken } = req.body ?? {};

  if (!idToken) {
    return res.status(400).json({ error: 'id_token_requerido' });
  }

  try {
    const { sub, name, picture } = await verifyGoogleToken(idToken);
    // Si el usuario ya personalizó su APODO, se respeta (antes cada login de Google
    // lo pisaba con el nombre de la cuenta). El nombre de Google solo se usa la
    // primera vez ($setOnInsert).
    let apodo = name;
    if (usuarios) {
      try {
        const existente = await usuarios.findOne({ googleSub: sub });
        if (existente?.apodo) apodo = existente.apodo;
      } catch { /* mongo caído: seguir con el nombre de Google */ }
      usuarios.updateOne(
        { googleSub: sub },
        { $set: { googleSub: sub, picture, ultimoLogin: Date.now() },
          $setOnInsert: { id: sub, apodo: name, creadoEn: Date.now() } },
        { upsert: true },
      ).catch((e) => log.warn('no se pudo persistir perfil Google —', e.message));
    }
    const token = signToken({ sub, name: apodo, picture });
    loginSuccessTotal.inc();
    log.info('login OK — sub:', sub);
    res.json({ token });
  } catch (err) {
    loginFailedTotal.inc();
    log.warn('token_invalido —', err.message);
    res.status(401).json({ error: 'token_invalido', detail: err.message });
  }
});

// Registro con email + contraseña + apodo. Emite el mismo JWT ({ sub, name }) que Google,
// usando el apodo como nombre visible en el juego.
app.post('/auth/register', async (req, res) => {
  const { email, password, apodo } = req.body ?? {};
  const errorValidacion = validarRegistro({ email, password, apodo });
  if (errorValidacion) return res.status(400).json({ error: errorValidacion });

  try {
    const usuario = await crearUsuario(deps, { email, password, apodo });
    const token = signToken({ sub: usuario.id, name: usuario.apodo, picture: '' });
    loginSuccessTotal.inc();
    log.info('registro OK — apodo:', usuario.apodo);
    res.status(201).json({ token });
  } catch (err) {
    if (err.message === 'email_en_uso') return res.status(409).json({ error: 'email_en_uso' });
    log.error('error en registro —', err.message);
    res.status(500).json({ error: 'error_interno' });
  }
});

// Login con email + contraseña.
app.post('/auth/login', async (req, res) => {
  const { email, password } = req.body ?? {};
  if (!email || !password) return res.status(400).json({ error: 'credenciales_requeridas' });

  try {
    const usuario = await autenticarUsuario(deps, { email, password });
    if (!usuario) {
      loginFailedTotal.inc();
      return res.status(401).json({ error: 'credenciales_invalidas' });
    }
    const token = signToken({ sub: usuario.id, name: usuario.apodo, picture: '' });
    loginSuccessTotal.inc();
    log.info('login local OK — apodo:', usuario.apodo);
    res.json({ token });
  } catch (err) {
    log.error('error en login —', err.message);
    res.status(500).json({ error: 'error_interno' });
  }
});

// Cambiar el APODO del jugador autenticado. Persiste en Mongo y re-emite el JWT
// con el nuevo nombre (el frontend reemplaza su token). Funciona para cuentas
// Google (googleSub) y locales (id).
app.post('/auth/apodo', async (req, res) => {
  const header = req.headers.authorization ?? '';
  const token  = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'sin_token' });

  let payload;
  try { payload = verifyToken(token); }
  catch { return res.status(401).json({ error: 'token_invalido' }); }

  const apodo = String(req.body?.apodo ?? '').trim();
  if (apodo.length < 2 || apodo.length > 20) return res.status(400).json({ error: 'apodo_invalido' });

  try {
    if (usuarios) {
      await usuarios.updateOne(
        { $or: [{ id: payload.sub }, { googleSub: payload.sub }] },
        { $set: { apodo } },
      );
    }
    const nuevoToken = signToken({ sub: payload.sub, name: apodo, picture: payload.picture ?? '' });
    log.info('apodo actualizado —', payload.sub, '→', apodo);
    res.json({ token: nuevoToken });
  } catch (err) {
    log.error('error al cambiar apodo —', err.message);
    res.status(500).json({ error: 'error_interno' });
  }
});

// DOMF001 + DOMF1302 — Health check con ping Redis
app.get('/health', async (_req, res) => {
  try {
    const ping = await redis.ping();
    res.json({
      service:   'auth',
      status:    'ok',
      redis:     ping === 'PONG' ? 'ok' : 'degraded',
      mongo:     usuarios ? 'ok' : 'down (cuentas en Redis, volátil)',
      uptime:    process.uptime(),
      timestamp: Date.now(),
    });
  } catch (err) {
    res.status(503).json({ service: 'auth', status: 'error', redis: 'down', error: err.message });
  }
});

app.listen(PORT, () => log.info(`:${PORT}`));
