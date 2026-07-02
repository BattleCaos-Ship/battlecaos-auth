import { describe, it, expect, beforeAll } from 'vitest';
import jwt from 'jsonwebtoken';
import { signToken, verifyToken } from '../jwt.js';

const TEST_SECRET = 'test-jwt-secret-that-is-at-least-32-chars';

beforeAll(() => {
  process.env.JWT_SECRET = TEST_SECRET;
});

// ── signToken ─────────────────────────────────────────────────────────────────

describe('signToken', () => {
  it('devuelve un string con formato JWT (3 partes separadas por punto)', () => {
    const token = signToken({ sub: 'uid-1', name: 'Test', picture: '' });
    expect(token).toBeTypeOf('string');
    expect(token.split('.')).toHaveLength(3);
  });

  it('incluye sub en el payload', () => {
    const token = signToken({ sub: 'uid-1', name: 'Test', picture: '' });
    const decoded = verifyToken(token);
    expect(decoded.sub).toBe('uid-1');
  });

  it('incluye name en el payload', () => {
    const token = signToken({ sub: 'uid-1', name: 'Jugador Uno', picture: '' });
    const decoded = verifyToken(token);
    expect(decoded.name).toBe('Jugador Uno');
  });

  it('incluye picture en el payload', () => {
    const token = signToken({ sub: 'uid-1', name: 'Test', picture: 'https://pic.test/img.jpg' });
    const decoded = verifyToken(token);
    expect(decoded.picture).toBe('https://pic.test/img.jpg');
  });

  it('agrega iat y exp automáticamente', () => {
    const token = signToken({ sub: 'uid-1', name: 'Test', picture: '' });
    const decoded = verifyToken(token);
    expect(decoded.iat).toBeDefined();
    expect(decoded.exp).toBeDefined();
  });

  it('la expiración es exactamente 24 h (86400 s) desde la emisión', () => {
    const token = signToken({ sub: 'uid-1', name: 'Test', picture: '' });
    const decoded = verifyToken(token);
    expect(decoded.exp - decoded.iat).toBe(86400);
  });

  it('dos llamadas generan tokens distintos (timestamps diferentes)', async () => {
    const t1 = signToken({ sub: 'uid-1', name: 'Test', picture: '' });
    await new Promise((r) => setTimeout(r, 1001));
    const t2 = signToken({ sub: 'uid-1', name: 'Test', picture: '' });
    expect(t1).not.toBe(t2);
  });
});

// ── verifyToken ───────────────────────────────────────────────────────────────

describe('verifyToken', () => {
  it('devuelve el payload para un token válido', () => {
    const token   = signToken({ sub: 'uid-2', name: 'User', picture: '' });
    const decoded = verifyToken(token);
    expect(decoded.sub).toBe('uid-2');
    expect(decoded.name).toBe('User');
  });

  it('lanza error para un token con formato incorrecto', () => {
    expect(() => verifyToken('no.es.un.jwt')).toThrow();
  });

  it('lanza error para un token con signature manipulada', () => {
    const token   = signToken({ sub: 'uid-1', name: 'Test', picture: '' });
    const tampered = token.slice(0, -5) + 'XXXXX';
    expect(() => verifyToken(tampered)).toThrow();
  });

  it('lanza error para un token firmado con otro secret', () => {
    const badToken = jwt.sign({ sub: 'uid-1' }, 'otro-secret-completamente-diferente');
    expect(() => verifyToken(badToken)).toThrow();
  });

  it('lanza TokenExpiredError para un token expirado', () => {
    const expiredToken = jwt.sign({ sub: 'uid-1' }, TEST_SECRET, { expiresIn: 0 });
    expect(() => verifyToken(expiredToken)).toThrow(/expired/i);
  });

  it('lanza error para un string vacío', () => {
    expect(() => verifyToken('')).toThrow();
  });
});
