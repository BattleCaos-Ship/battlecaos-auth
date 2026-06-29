import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import { createRedis } from './redis.js';
import { log } from './logger.js';
import { verifyGoogleToken } from './auth/google.js';
import { signToken } from './auth/jwt.js';

const PORT   = process.env.AUTH_PORT    ?? 3001;
const ORIGIN = process.env.CLIENT_ORIGIN ?? 'http://localhost:5173';

const app   = express();
const redis = createRedis();

await redis.connect();

app.use(helmet());
app.use(cors({ origin: ORIGIN }));
app.use(express.json());

// DOMF101 — Verificar Google idToken y emitir JWT propio
app.post('/auth/google', async (req, res) => {
  const { idToken } = req.body ?? {};

  if (!idToken) {
    return res.status(400).json({ error: 'id_token_requerido' });
  }

  try {
    const { sub, name, picture } = await verifyGoogleToken(idToken);
    const token = signToken({ sub, name, picture });
    log.info('login OK — sub:', sub);
    res.json({ token });
  } catch (err) {
    log.warn('token_invalido —', err.message);
    res.status(401).json({ error: 'token_invalido', detail: err.message });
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
      uptime:    process.uptime(),
      timestamp: Date.now(),
    });
  } catch (err) {
    res.status(503).json({ service: 'auth', status: 'error', redis: 'down', error: err.message });
  }
});

app.listen(PORT, () => log.info(`:${PORT}`));
