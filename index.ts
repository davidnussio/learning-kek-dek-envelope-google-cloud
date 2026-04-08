import { KeyManagementServiceClient } from "@google-cloud/kms";
import crypto from "node:crypto";

// ─── CONFIGURAZIONE ───────────────────────────────────────────
// Imposta queste variabili d'ambiente oppure usa i default.
// Vedi .env.example per un template.

const GCP_PROJECT = process.env.GCP_PROJECT ?? "my-project";
const GCP_LOCATION = process.env.GCP_LOCATION ?? "europe-west6";
const KMS_KEYRING = process.env.KMS_KEYRING ?? "envelope-keyring";
const KMS_KEY = process.env.KMS_KEY ?? "envelope-kek";

const kms = new KeyManagementServiceClient();

// La risorsa KEK vive in KMS — la chiave non esce MAI
const KEK_RESOURCE = `projects/${GCP_PROJECT}/locations/${GCP_LOCATION}/keyRings/${KMS_KEYRING}/cryptoKeys/${KMS_KEY}`;

const ALGORITHM = "aes-256-gcm";

export interface EncryptedRecord {
  ciphertext: string;
  iv: string;
  authTag: string;
  wrappedDek: string;
  kekVersion: string;
}

// ─── CIFRATURA ────────────────────────────────────────────────

export async function encrypt(plaintext: string): Promise<EncryptedRecord> {
  // 1. Genera il DEK localmente
  const dek = crypto.randomBytes(32);

  // 2. Chiedi a KMS di wrappare (cifrare) il DEK con il KEK
  //    Il KEK non esce mai da KMS: è KMS che fa il wrapping
  const [encryptResponse] = await kms.encrypt({
    name: KEK_RESOURCE,
    plaintext: dek,
  });
  if (!encryptResponse.ciphertext)
    throw new Error("KMS encrypt returned no ciphertext");
  const wrappedDekBuffer = encryptResponse.ciphertext;

  // 3. Cifra i dati con il DEK locale (AES-256-GCM)
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(ALGORITHM, dek, iv);
  const ciphertext = Buffer.concat([
    cipher.update(plaintext, "utf8"),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();

  // 4. Il DEK in chiaro esce dalla memoria — non lo salvi MAI
  dek.fill(0); // zero-fill esplicito per sicurezza

  // 5. Salvi nel DB solo questo oggetto:
  return {
    ciphertext: ciphertext.toString("base64"),
    iv: iv.toString("base64"),
    authTag: authTag.toString("base64"),
    wrappedDek: Buffer.from(wrappedDekBuffer).toString("base64"),
    kekVersion: KEK_RESOURCE, // utile per la rotazione futura
  };
}

// ─── DECIFRATURA ──────────────────────────────────────────────

export async function decrypt(record: EncryptedRecord): Promise<string> {
  const { ciphertext, iv, authTag, wrappedDek, kekVersion } = record;

  // 1. KMS decifra il wrappedDek → restituisce il DEK in chiaro
  //    Il KEK non esce mai da KMS: è KMS che fa il lavoro
  const [decryptResponse] = await kms.decrypt({
    name: kekVersion, // supporta vecchie versioni del KEK
    ciphertext: Buffer.from(wrappedDek, "base64"),
  });
  if (!decryptResponse.plaintext)
    throw new Error("KMS decrypt returned no plaintext");

  const dek = Buffer.from(decryptResponse.plaintext);

  // 2. Decifra i dati con il DEK recuperato
  const decipher = crypto.createDecipheriv(
    ALGORITHM,
    dek,
    Buffer.from(iv, "base64"),
  );
  decipher.setAuthTag(Buffer.from(authTag, "base64"));

  const plaintext =
    decipher.update(Buffer.from(ciphertext, "base64"), undefined, "utf8") +
    decipher.final("utf8");

  // 3. Zero-fill del DEK appena finito (sul buffer originale, non su una copia)
  dek.fill(0);

  return plaintext;
}

// ─── RE-ENCRYPTION (ROTAZIONE KEK) ───────────────────────────

export async function rekeyRecord(
  record: EncryptedRecord,
): Promise<EncryptedRecord> {
  // 1. Unwrap il DEK con la vecchia versione del KEK
  const [decryptResponse] = await kms.decrypt({
    name: record.kekVersion,
    ciphertext: Buffer.from(record.wrappedDek, "base64"),
  });
  if (!decryptResponse.plaintext)
    throw new Error("KMS decrypt returned no plaintext");

  const dek = Buffer.from(decryptResponse.plaintext);

  // 2. Re-wrap il DEK con la nuova primary version del KEK
  const [encryptResponse] = await kms.encrypt({
    name: KEK_RESOURCE,
    plaintext: dek,
  });
  if (!encryptResponse.ciphertext)
    throw new Error("KMS encrypt returned no ciphertext");

  // 3. Zero-fill del DEK
  dek.fill(0);

  // 4. Solo wrappedDek e kekVersion cambiano — ciphertext, iv, authTag restano uguali
  return {
    ...record,
    wrappedDek: Buffer.from(encryptResponse.ciphertext).toString("base64"),
    kekVersion: KEK_RESOURCE,
  };
}

// ─── ESEMPIO DI USO ───────────────────────────────────────────

async function main() {
  const secret = "Il segreto che voglio proteggere con envelope encryption";

  console.log("Envelope Encryption con Google Cloud KMS\n");
  console.log("Configurazione:");
  console.log(`  GCP_PROJECT:  ${GCP_PROJECT}`);
  console.log(`  GCP_LOCATION: ${GCP_LOCATION}`);
  console.log(`  KMS_KEYRING:  ${KMS_KEYRING}`);
  console.log(`  KMS_KEY:      ${KMS_KEY}`);
  console.log(`  KEK_RESOURCE: ${KEK_RESOURCE}\n`);

  console.log("Plaintext originale:", secret);

  const encrypted = await encrypt(secret);
  console.log("Record cifrato:", encrypted);

  const decrypted = await decrypt(encrypted);
  console.log("Plaintext decifrato:", decrypted);
}

main().catch(console.error);
