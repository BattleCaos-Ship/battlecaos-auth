import { randomBytes, scryptSync, timingSafeEqual, randomUUID } from 'crypto';

// Registro/login local con contraseña. El hash usa scrypt (integrado en Node — sin dependencias
// externas). Formato almacenado: "salt:hash".
//
// ALMACÉN: las cuentas viven en MongoDB (colección `usuarios`, durable). Redis (`user:{email}`)
// queda como legado: si un usuario existe solo en Redis (cuentas previas a la migración), se
// migra a Mongo en su siguiente login (migración perezosa). Si Mongo no está disponible
// (deps.usuarios == null), se mantiene el camino Redis original para no bloquear el desarrollo.

export function hashPassword(password) {
  const salt = randomBytes(16).toString('hex');
  const hash = scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

export function verifyPassword(password, stored) {
  const [salt, hash] = (stored ?? '').split(':');
  if (!salt || !hash) return false;
  const esperado = Buffer.from(hash, 'hex');
  const calculado = scryptSync(password, salt, 64);
  return esperado.length === calculado.length && timingSafeEqual(esperado, calculado);
}

// Validaciones de entrada. Devuelve un código de error o null si todo está bien.
export function validarRegistro({ email, password, apodo }) {
  if (!email || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return 'email_invalido';
  if (!password || password.length < 6) return 'password_corta';
  if (!apodo || apodo.trim().length < 2 || apodo.trim().length > 20) return 'apodo_invalido';
  return null;
}

const claveUsuario = (email) => `user:${String(email).trim().toLowerCase()}`;
const publico = (u) => ({ id: u.id, email: u.email, apodo: u.apodo });

// Crea el usuario si el email no existe. Devuelve { id, email, apodo } o lanza 'email_en_uso'.
// deps = { usuarios (colección Mongo | null), redis }.
export async function crearUsuario({ usuarios, redis }, { email, password, apodo }) {
  const usuario = {
    id:           randomUUID(),
    email:        email.trim().toLowerCase(),
    apodo:        apodo.trim(),
    passwordHash: hashPassword(password),
    creadoEn:     Date.now(),
  };

  if (usuarios) {
    try {
      await usuarios.insertOne(usuario);
    } catch (err) {
      // E11000: violación del índice único de email → duplicado (chequeo atómico en la BD).
      if (err?.code === 11000) throw new Error('email_en_uso');
      throw err;
    }
    return publico(usuario);
  }

  // Camino legado (sin Mongo): SET NX previene duplicados de forma atómica en Redis.
  const ok = await redis.set(claveUsuario(email), JSON.stringify(usuario), 'NX');
  if (!ok) throw new Error('email_en_uso');
  return publico(usuario);
}

// Verifica credenciales. Devuelve { id, email, apodo } o null si no coinciden.
// Busca primero en Mongo; si el usuario solo existe en Redis (cuenta anterior a la
// migración), lo valida allí y lo COPIA a Mongo (migración perezosa, una sola vez).
export async function autenticarUsuario({ usuarios, redis }, { email, password }) {
  const emailNorm = String(email).trim().toLowerCase();

  if (usuarios) {
    const u = await usuarios.findOne({ email: emailNorm });
    if (u) return verifyPassword(password, u.passwordHash) ? publico(u) : null;

    // No está en Mongo: ¿existe como cuenta legada en Redis?
    const raw = redis ? await redis.get(claveUsuario(emailNorm)) : null;
    if (!raw) return null;
    const legado = JSON.parse(raw);
    if (!verifyPassword(password, legado.passwordHash)) return null;
    try { await usuarios.insertOne(legado); } catch { /* carrera: otro login ya lo migró */ }
    return publico(legado);
  }

  // Camino legado (sin Mongo).
  const raw = await redis.get(claveUsuario(emailNorm));
  if (!raw) return null;
  const usuario = JSON.parse(raw);
  if (!verifyPassword(password, usuario.passwordHash)) return null;
  return publico(usuario);
}
