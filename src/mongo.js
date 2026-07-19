import dns from 'node:dns';
import { MongoClient } from 'mongodb';
import { log } from './logger.js';

// Conecta con tolerancia al resolver DNS de Node en Windows: el esquema mongodb+srv://
// necesita una consulta SRV y el resolver interno de Node (c-ares) a veces falla con el DNS
// del sistema aunque nslookup funcione ('querySrv ECONNREFUSED'). Si pasa, se reintenta una
// vez forzando DNS públicos (Google/Cloudflare) para el proceso.
async function conectar(url) {
  try {
    const client = new MongoClient(url, { serverSelectionTimeoutMS: 4000 });
    await client.connect();
    return client;
  } catch (err) {
    if (!/querySrv|ESERVFAIL|EREFUSED/i.test(String(err?.message ?? err))) throw err;
    log.warn('resolución SRV falló con el DNS del sistema — reintentando con DNS públicos (8.8.8.8)');
    dns.setServers(['8.8.8.8', '1.1.1.1']);
    const client = new MongoClient(url, { serverSelectionTimeoutMS: 8000 });
    await client.connect();
    return client;
  }
}

// ── MongoDB: almacén DURABLE de cuentas de usuario (Fase 2 del plan de escalabilidad) ──
// Redis es en memoria/volátil: un reinicio sin persistencia pierde las cuentas. Las cuentas
// (registro local y perfil Google) viven ahora en Mongo; Redis queda como caché/estado caliente.
//
// MONGO_URL:  connection string de Atlas (mongodb+srv://usuario:password@cluster...) — es el
//             secret del proyecto: vive en el .env (gitignoreado), nunca en el código ni el repo.
// MONGO_DB:   nombre de la base (por defecto 'battlecaos').

export async function createMongo() {
  const url = process.env.MONGO_URL;
  if (!url) throw new Error('MONGO_URL no definida — configura el connection string de Atlas en el .env');
  const dbName = process.env.MONGO_DB ?? 'battlecaos';

  const client = await conectar(url);
  const db = client.db(dbName);

  // Índices: email único (previene registros duplicados de forma atómica, el "índice" que
  // en Redis se simulaba con SET NX) + googleSub para el upsert de logins con Google.
  const usuarios = db.collection('usuarios');
  await usuarios.createIndex({ email: 1 }, { unique: true, sparse: true });
  await usuarios.createIndex({ googleSub: 1 }, { sparse: true });

  log.info(`mongo conectado — db: ${dbName}`);
  return { client, db, usuarios };
}
