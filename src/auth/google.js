import { OAuth2Client } from 'google-auth-library';

const client = new OAuth2Client(process.env.GOOGLE_CLIENT_ID);

/**
 * Verifica un idToken emitido por Google Identity Services.
 * Retorna { sub, name, picture } si es válido.
 * Lanza un error si el token es inválido, expirado o de otra audience.
 */
export async function verifyGoogleToken(idToken) {
  const ticket = await client.verifyIdToken({
    idToken,
    audience: process.env.GOOGLE_CLIENT_ID,
  });

  const { sub, name, picture } = ticket.getPayload();
  return { sub, name, picture };
}
