import { Config, Effect, Layer, Schema } from "effect"
import { NodeSdk } from "@effect/opentelemetry"
import {
  ConsoleSpanExporter,
  BatchSpanProcessor,
  SimpleSpanProcessor,
} from "@opentelemetry/sdk-trace-base"
import { OTLPTraceExporter } from "@opentelemetry/exporter-trace-otlp-http"
import { KeyManagementServiceClient } from "@google-cloud/kms"
import crypto from "node:crypto"

// ─── CONFIGURAZIONE ───────────────────────────────────────────

const KmsConfig = Config.all({
  gcpProject: Config.string("GCP_PROJECT").pipe(
    Config.withDefault("my-project"),
  ),
  gcpLocation: Config.string("GCP_LOCATION").pipe(
    Config.withDefault("europe-west6"),
  ),
  kmsKeyring: Config.string("KMS_KEYRING").pipe(
    Config.withDefault("envelope-keyring"),
  ),
  kmsKey: Config.string("KMS_KEY").pipe(Config.withDefault("envelope-kek")),
})

// ─── DOMINIO ──────────────────────────────────────────────────

class KmsEncryptError extends Schema.TaggedError<KmsEncryptError>()(
  "KmsEncryptError",
  { cause: Schema.Defect },
) {}

class KmsDecryptError extends Schema.TaggedError<KmsDecryptError>()(
  "KmsDecryptError",
  { cause: Schema.Defect },
) {}

export class EncryptedRecord extends Schema.Class<EncryptedRecord>(
  "EncryptedRecord",
)({
  ciphertext: Schema.String,
  iv: Schema.String,
  authTag: Schema.String,
  wrappedDek: Schema.String,
  kekVersion: Schema.String,
}) {}

const ALGORITHM = "aes-256-gcm"

// ─── KMS SERVICE ──────────────────────────────────────────────

class KmsClient extends Effect.Service<KmsClient>()("KmsClient", {
  scoped: Effect.gen(function* () {
    const config = yield* KmsConfig
    const client = new KeyManagementServiceClient()
    const kekResource = `projects/${config.gcpProject}/locations/${config.gcpLocation}/keyRings/${config.kmsKeyring}/cryptoKeys/${config.kmsKey}`

    yield* Effect.logInfo("KMS client initialized", { kekResource })

    const wrapDek = Effect.fn("KmsClient.wrapDek")(function* (dek: Buffer) {
      yield* Effect.annotateCurrentSpan("kms.operation", "encrypt")
      const [response] = yield* Effect.tryPromise({
        try: () => client.encrypt({ name: kekResource, plaintext: dek }),
        catch: (cause) => new KmsEncryptError({ cause }),
      })
      if (!response.ciphertext) {
        return yield* Effect.fail(
          new KmsEncryptError({ cause: new Error("KMS encrypt returned no ciphertext") }),
        )
      }
      return {
        wrappedDek: Buffer.from(response.ciphertext),
        kekVersion: kekResource,
      }
    })

    const unwrapDek = Effect.fn("KmsClient.unwrapDek")(function* (
      wrappedDek: Buffer,
      kekVersion: string,
    ) {
      yield* Effect.annotateCurrentSpan("kms.operation", "decrypt")
      const [response] = yield* Effect.tryPromise({
        try: () =>
          client.decrypt({ name: kekVersion, ciphertext: wrappedDek }),
        catch: (cause) => new KmsDecryptError({ cause }),
      })
      if (!response.plaintext) {
        return yield* Effect.fail(
          new KmsDecryptError({ cause: new Error("KMS decrypt returned no plaintext") }),
        )
      }
      return Buffer.from(response.plaintext)
    })

    return { wrapDek, unwrapDek, kekResource } as const
  }),
}) {}

// ─── ENVELOPE ENCRYPTION SERVICE ──────────────────────────────

class EnvelopeCrypto extends Effect.Service<EnvelopeCrypto>()(
  "EnvelopeCrypto",
  {
    dependencies: [KmsClient.Default],
    scoped: Effect.gen(function* () {
      const kms = yield* KmsClient

      const encrypt = Effect.fn("EnvelopeCrypto.encrypt")(function* (
        plaintext: string,
      ) {
        // 1. Genera DEK locale
        const dek = crypto.randomBytes(32)
        yield* Effect.annotateCurrentSpan("dek.size", 256)

        // 2. Wrappa il DEK con KMS (il KEK non esce MAI da KMS)
        const { wrappedDek, kekVersion } = yield* kms.wrapDek(dek)
        yield* Effect.logDebug("DEK wrapped via KMS")

        // 3. Cifra i dati con AES-256-GCM
        const iv = crypto.randomBytes(12)
        const cipher = crypto.createCipheriv(ALGORITHM, dek, iv)
        const ciphertext = Buffer.concat([
          cipher.update(plaintext, "utf8"),
          cipher.final(),
        ])
        const authTag = cipher.getAuthTag()

        // 4. Zero-fill del DEK in chiaro
        dek.fill(0)

        yield* Effect.logInfo("Data encrypted successfully")

        return new EncryptedRecord({
          ciphertext: ciphertext.toString("base64"),
          iv: iv.toString("base64"),
          authTag: authTag.toString("base64"),
          wrappedDek: wrappedDek.toString("base64"),
          kekVersion,
        })
      })

      const decrypt = Effect.fn("EnvelopeCrypto.decrypt")(function* (
        record: EncryptedRecord,
      ) {
        // 1. KMS decifra il wrappedDek → DEK in chiaro
        const dek = yield* kms.unwrapDek(
          Buffer.from(record.wrappedDek, "base64"),
          record.kekVersion,
        )
        yield* Effect.logDebug("DEK unwrapped via KMS")

        // 2. Decifra i dati con il DEK
        const decipher = crypto.createDecipheriv(
          ALGORITHM,
          dek,
          Buffer.from(record.iv, "base64"),
        )
        decipher.setAuthTag(Buffer.from(record.authTag, "base64"))
        const plaintext =
          decipher.update(
            Buffer.from(record.ciphertext, "base64"),
            undefined,
            "utf8",
          ) + decipher.final("utf8")

        // 3. Zero-fill del DEK
        dek.fill(0)

        yield* Effect.logInfo("Data decrypted successfully")
        return plaintext
      })

      const rekey = Effect.fn("EnvelopeCrypto.rekey")(function* (
        record: EncryptedRecord,
      ) {
        // 1. Unwrap DEK con la vecchia versione del KEK
        const dek = yield* kms.unwrapDek(
          Buffer.from(record.wrappedDek, "base64"),
          record.kekVersion,
        )

        // 2. Re-wrap con la nuova primary version
        const { wrappedDek, kekVersion } = yield* kms.wrapDek(dek)

        // 3. Zero-fill del DEK
        dek.fill(0)

        yield* Effect.logInfo("Record re-keyed successfully")

        return new EncryptedRecord({
          ...record,
          wrappedDek: wrappedDek.toString("base64"),
          kekVersion,
        })
      })

      return { encrypt, decrypt, rekey } as const
    }),
  },
) {}

// ─── TELEMETRY LAYER ──────────────────────────────────────────

const OtlpEndpoint = Config.string("OTEL_EXPORTER_OTLP_ENDPOINT").pipe(
  Config.withDefault("http://localhost:4318"),
)

const TracingBackend = Config.literal("console", "otlp")("TRACING_BACKEND").pipe(
  Config.withDefault("console"),
)

const TracingLive = Layer.unwrapEffect(
  Effect.gen(function* () {
    const backend = yield* TracingBackend

    if (backend === "otlp") {
      const endpoint = yield* OtlpEndpoint
      yield* Effect.logInfo("Tracing via OTLP", { endpoint })
      return NodeSdk.layer(() => ({
        resource: { serviceName: "envelope-encryption" },
        spanProcessor: new BatchSpanProcessor(
          new OTLPTraceExporter({ url: `${endpoint}/v1/traces` }),
        ),
      }))
    }

    yield* Effect.logInfo("Tracing via console")
    return NodeSdk.layer(() => ({
      resource: { serviceName: "envelope-encryption" },
      spanProcessor: new SimpleSpanProcessor(new ConsoleSpanExporter()),
    }))
  }),
)

// ─── PROGRAMMA PRINCIPALE ─────────────────────────────────────

const program = Effect.gen(function* () {
  const envelope = yield* EnvelopeCrypto
  const config = yield* KmsConfig

  yield* Effect.logInfo("Envelope Encryption con Google Cloud KMS (Effect)")
  yield* Effect.logInfo("Configurazione", {
    gcpProject: config.gcpProject,
    gcpLocation: config.gcpLocation,
    kmsKeyring: config.kmsKeyring,
    kmsKey: config.kmsKey,
  })

  const secret = "Il segreto che voglio proteggere con envelope encryption"
  yield* Effect.logInfo("Plaintext originale", { secret })

  const encrypted = yield* envelope.encrypt(secret)
  yield* Effect.logInfo("Record cifrato", {
    ciphertext: encrypted.ciphertext,
    wrappedDek: encrypted.wrappedDek.slice(0, 20) + "...",
    kekVersion: encrypted.kekVersion,
  })

  const decrypted = yield* envelope.decrypt(encrypted)
  yield* Effect.logInfo("Plaintext decifrato", { decrypted })
}).pipe(Effect.withSpan("main"))

// ─── ESECUZIONE ───────────────────────────────────────────────

const MainLive = Layer.mergeAll(EnvelopeCrypto.Default, TracingLive)

Effect.runPromise(Effect.provide(program, MainLive)).catch(console.error)
