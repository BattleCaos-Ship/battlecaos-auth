import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import { createRedis } from './redis.js';
import { createMongo } from './mongo.js';
import { log } from './logger.js';
import { verifyGoogleToken } from './auth/google.js';
import { signToken } from './auth/jwt.js';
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
    const token = signToken({ sub, name, picture });
    loginSuccessTotal.inc();
    log.info('login OK — sub:', sub);
    // Persistir/actualizar el perfil Google en Mongo (durable) — sin bloquear la respuesta.
    if (usuarios) {
      usuarios.updateOne(
        { googleSub: sub },
        { $set: { googleSub: sub, apodo: name, picture, ultimoLogin: Date.now() },
          $setOnInsert: { id: sub, creadoEn: Date.now() } },
        { upsert: true },
      ).catch((e) => log.warn('no se pudo persistir perfil Google —', e.message));
    }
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
