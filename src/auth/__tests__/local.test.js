import { describe, it, expect } from 'vitest';
import {
  hashPassword, verifyPassword, validarRegistro,
  crearUsuario, autenticarUsuario,
} from '../local.js';

// Colección Mongo simulada: índice único por email (lanza code 11000 en duplicado).
function fakeUsuarios() {
  const docs = [];
  return {
    docs,
    async insertOne(doc) {
      if (doc.email && docs.some((d) => d.email === doc.email)) {
        const err = new Error('E11000 duplicate key'); err.code = 11000; throw err;
      }
      docs.push(doc);
    },
    async findOne(q) { return docs.find((d) => d.email === q.email) ?? null; },
  };
}

// Redis simulado (solo lo que usa local.js: get / set NX).
function fakeRedis() {
  const store = {};
  return {
    store,
    async get(k) { return store[k] ?? null; },
    async set(k, v, nx) { if (nx === 'NX' && store[k]) return null; store[k] = v; return 'OK'; },
  };
}

const datos = { email: 'ana@test.com', password: 'secreta1', apodo: 'Ana' };

describe('crearUsuario (Mongo)', () => {
  it('crea el usuario en la colección y devuelve el perfil público', async () => {
    const usuarios = fakeUsuarios();
    const u = await crearUsuario({ usuarios, redis: fakeRedis() }, datos);
    expect(u).toEqual({ id: expect.any(String), email: 'ana@test.com', apodo: 'Ana' });
    expect(usuarios.docs).toHaveLength(1);
    expect(usuarios.docs[0].passwordHash).toContain(':'); // salt:hash, nunca texto plano
  });

  it('email duplicado → email_en_uso (índice único)', async () => {
    const usuarios = fakeUsuarios();
    const deps = { usuarios, redis: fakeRedis() };
    await crearUsuario(deps, datos);
    await expect(crearUsuario(deps, datos)).rejects.toThrow('email_en_uso');
  });

  it('sin Mongo (usuarios null) usa el camino legado en Redis', async () => {
    const redis = fakeRedis();
    const u = await crearUsuario({ usuarios: null, redis }, datos);
    expect(u.apodo).toBe('Ana');
    expect(redis.store['user:ana@test.com']).toBeTruthy();
  });
});

describe('autenticarUsuario (Mongo + migración perezosa)', () => {
  it('login correcto contra Mongo', async () => {
    const usuarios = fakeUsuarios();
    const deps = { usuarios, redis: fakeRedis() };
    await crearUsuario(deps, datos);
    const u = await autenticarUsuario(deps, { email: 'ana@test.com', password: 'secreta1' });
    expect(u?.apodo).toBe('Ana');
  });

  it('password incorrecta → null', async () => {
    const usuarios = fakeUsuarios();
    const deps = { usuarios, redis: fakeRedis() };
    await crearUsuario(deps, datos);
    expect(await autenticarUsuario(deps, { email: 'ana@test.com', password: 'mala' })).toBeNull();
  });

  it('cuenta legada SOLO en Redis: login OK y se MIGRA a Mongo', async () => {
    const redis = fakeRedis();
    // La cuenta existe únicamente en Redis (creada antes de la migración).
    await crearUsuario({ usuarios: null, redis }, datos);
    const usuarios = fakeUsuarios();
    const u = await autenticarUsuario({ usuarios, redis }, { email: 'ana@test.com', password: 'secreta1' });
    expect(u?.apodo).toBe('Ana');
    expect(usuarios.docs).toHaveLength(1); // migrada: ahora vive en Mongo
    // El siguiente login ya resuelve directo en Mongo.
    const u2 = await autenticarUsuario({ usuarios, redis: null }, { email: 'ana@test.com', password: 'secreta1' });
    expect(u2?.apodo).toBe('Ana');
  });

  it('usuario inexistente → null', async () => {
    const deps = { usuarios: fakeUsuarios(), redis: fakeRedis() };
    expect(await autenticarUsuario(deps, { email: 'nadie@test.com', password: 'x' })).toBeNull();
  });
});

describe('helpers', () => {
  it('hash/verify de contraseña', () => {
    const h = hashPassword('clave123');
    expect(verifyPassword('clave123', h)).toBe(true);
    expect(verifyPassword('otra', h)).toBe(false);
  });

  it('validarRegistro detecta entradas inválidas', () => {
    expect(validarRegistro(datos)).toBeNull();
    expect(validarRegistro({ ...datos, email: 'malemail' })).toBe('email_invalido');
    expect(validarRegistro({ ...datos, password: '123' })).toBe('password_corta');
    expect(validarRegistro({ ...datos, apodo: 'x' })).toBe('apodo_invalido');
  });
});
