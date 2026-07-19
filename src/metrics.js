import client from 'prom-client';

export const register = new client.Registry();
client.collectDefaultMetrics({ register, prefix: 'auth_' });

export const httpDuration = new client.Histogram({
  name: 'http_server_requests_seconds',
  help: 'Duración de solicitudes HTTP',
  labelNames: ['method', 'route', 'status'],
  buckets: [0.05, 0.1, 0.3, 0.5, 1, 2, 5],
  registers: [register],
});

export const loginSuccessTotal = new client.Counter({
  name: 'auth_login_success_total',
  help: 'Logins con Google verificados correctamente',
  registers: [register],
});

export const loginFailedTotal = new client.Counter({
  name: 'auth_login_failed_total',
  help: 'Intentos de login con token inválido o expirado',
  registers: [register],
});
