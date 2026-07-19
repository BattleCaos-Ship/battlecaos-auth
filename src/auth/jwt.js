import jwt from 'jsonwebtoken';

/**
 * Firma un JWT propio con el payload del jugador.
 * El Gateway lo verifica localmente con el mismo JWT_SECRET.
 */
export function signToken(payload) {
  return jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: '24h' });
}

/**
 * Verifica y decodifica un JWT propio.
 * Lanza JsonWebTokenError si es inválido o expirado.
 */
export function verifyToken(token) {
  return jwt.verify(token, process.env.JWT_SECRET);
}
