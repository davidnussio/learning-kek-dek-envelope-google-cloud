# Envelope Encryption con Effect — Tutorial

Questo documento spiega passo-passo il codice in `effect-demo.ts`: una riscrittura
"effectful" dell'envelope encryption con Google Cloud KMS.

---

## Indice

1. [Cos'è Effect (in 30 secondi)](#cosè-effect-in-30-secondi)
2. [Struttura del file](#struttura-del-file)
3. [Configurazione type-safe con `Config`](#1-configurazione-type-safe)
4. [Dominio con `Schema`](#2-dominio-con-schema)
5. [Servizi con `Effect.Service`](#3-servizi-con-effectservice)
6. [Funzioni tracciate con `Effect.fn`](#4-funzioni-tracciate-con-effectfn)
7. [Gestione errori tipizzata](#5-gestione-errori-tipizzata)
8. [Telemetria e tracing](#6-telemetria-e-tracing)
9. [Composizione con Layer](#7-composizione-con-layer)
10. [Esecuzione](#8-esecuzione)
11. [Jaeger con Docker](#jaeger-con-docker)

---

## Cos'è Effect (in 30 secondi)

Effect è un framework TypeScript che porta nella pratica concetti di programmazione
funzionale: gestione errori nel type system, dependency injection tramite servizi e
layer, tracing/logging integrati, e composizione di operazioni asincrone senza
try/catch.

Il tipo fondamentale è:

```ts
Effect<Success, Error, Requirements>
//       ↑        ↑         ↑
//   cosa ritorna  cosa può fallire  di cosa ha bisogno
```

Quando `Error = never` → l'effetto non può fallire.
Quando `Requirements = never` → l'effetto non ha dipendenze e può essere eseguito.

---

## Struttura del file

```
effect-demo.ts
├── Configurazione    → Config.all + Config.withDefault
├── Dominio           → Schema.TaggedError, Schema.Class
├── KmsClient         → Effect.Service (wrappa il SDK Google KMS)
├── EnvelopeCrypto    → Effect.Service (encrypt / decrypt / rekey)
├── TracingLive       → Layer dinamico (console o OTLP)
├── program           → Effect.gen + Effect.withSpan
└── Esecuzione        → Effect.provide + Effect.runPromise
```

---

## 1. Configurazione type-safe

```ts
const KmsConfig = Config.all({
  gcpProject: Config.string("GCP_PROJECT").pipe(
    Config.withDefault("my-project"),
  ),
  // ...
})
```

`Config.all` crea un oggetto di configurazione che:
- Legge le variabili d'ambiente automaticamente (Bun carica `.env` da solo)
- Fornisce valori di default con `Config.withDefault`
- Fallisce con un errore `ConfigError` se una variabile obbligatoria manca
- È **lazy**: viene letto solo quando l'effetto viene eseguito

Per il backend di tracing usiamo `Config.literal` che accetta solo valori specifici:

```ts
const TracingBackend = Config.literal("console", "otlp")("TRACING_BACKEND").pipe(
  Config.withDefault("console"),
)
```

Se metti `TRACING_BACKEND=banana` nel `.env`, Effect fallisce con un errore chiaro
a compile-time nel tipo e a runtime nel messaggio.

---

## 2. Dominio con Schema

### Errori tipizzati

```ts
class KmsEncryptError extends Schema.TaggedError<KmsEncryptError>()(
  "KmsEncryptError",
  { cause: Schema.Defect },
) {}
```

`Schema.TaggedError` crea una classe errore con:
- Un campo `_tag: "KmsEncryptError"` per il pattern matching
- Validazione automatica dei campi
- Integrazione con il canale errore di Effect (`Effect<A, KmsEncryptError, R>`)

Puoi poi gestire errori specifici con:

```ts
effect.pipe(
  Effect.catchTag("KmsEncryptError", (e) => /* gestisci */),
  Effect.catchTag("KmsDecryptError", (e) => /* gestisci */),
)
```

### Record di dominio

```ts
export class EncryptedRecord extends Schema.Class<EncryptedRecord>(
  "EncryptedRecord",
)({
  ciphertext: Schema.String,
  iv: Schema.String,
  authTag: Schema.String,
  wrappedDek: Schema.String,
  kekVersion: Schema.String,
}) {}
```

`Schema.Class` ti dà:
- Un costruttore validato (`new EncryptedRecord({...})`)
- Encoder/decoder JSON automatici
- Type guard e pattern matching

---

## 3. Servizi con `Effect.Service`

Un servizio in Effect è un componente riutilizzabile con dependency injection
automatica. Si definisce con `Effect.Service`:

```ts
class KmsClient extends Effect.Service<KmsClient>()("KmsClient", {
  scoped: Effect.gen(function* () {
    // costruzione del servizio
    const config = yield* KmsConfig
    const client = new KeyManagementServiceClient()

    // metodi del servizio
    const wrapDek = Effect.fn("KmsClient.wrapDek")(function* (dek: Buffer) {
      // ...
    })

    return { wrapDek, unwrapDek, kekResource } as const
  }),
}) {}
```

Punti chiave:
- `"KmsClient"` è l'identificatore unico del servizio (il "tag")
- `scoped:` significa che il servizio ha un ciclo di vita gestito (setup/teardown)
- `yield* KmsConfig` legge la configurazione — è una dipendenza implicita
- `as const` alla fine garantisce l'inferenza corretta dei tipi
- Effect genera automaticamente un layer `KmsClient.Default` che puoi comporre

### Dipendenze tra servizi

```ts
class EnvelopeCrypto extends Effect.Service<EnvelopeCrypto>()(
  "EnvelopeCrypto",
  {
    dependencies: [KmsClient.Default],  // ← dipende da KmsClient
    scoped: Effect.gen(function* () {
      const kms = yield* KmsClient      // ← accede al servizio
      // ...
    }),
  },
) {}
```

`dependencies: [KmsClient.Default]` dice a Effect di costruire `KmsClient`
prima di `EnvelopeCrypto`. Non devi fare wiring manuale — Effect risolve il
grafo delle dipendenze per te.

---

## 4. Funzioni tracciate con `Effect.fn`

```ts
const encrypt = Effect.fn("EnvelopeCrypto.encrypt")(function* (
  plaintext: string,
) {
  yield* Effect.annotateCurrentSpan("dek.size", 256)
  // ...
})
```

`Effect.fn("nome-span")` crea una funzione che:
- Ritorna un `Effect` (composabile, lazy)
- Crea automaticamente uno **span di tracing** con quel nome
- Cattura stack trace precisi in caso di errore
- Supporta `yield*` per comporre altri effetti

`Effect.annotateCurrentSpan` aggiunge attributi chiave-valore allo span corrente,
visibili poi in Jaeger/console.

---

## 5. Gestione errori tipizzata

Nel codice originale gli errori sono `throw new Error(...)` — non tracciati dal
type system. In Effect:

```ts
const [response] = yield* Effect.tryPromise({
  try: () => client.encrypt({ name: kekResource, plaintext: dek }),
  catch: (cause) => new KmsEncryptError({ cause }),
})
```

`Effect.tryPromise` wrappa una Promise e:
- Se la Promise risolve → successo
- Se la Promise rigetta → chiama `catch` per trasformare l'errore in un tipo noto

L'errore `KmsEncryptError` appare nel tipo dell'effetto:

```ts
Effect<{ wrappedDek: Buffer; kekVersion: string }, KmsEncryptError, never>
```

Il compilatore ti **obbliga** a gestire o propagare l'errore. Niente errori
silenziosi.

---

## 6. Telemetria e tracing

### Layer dinamico

Il layer di tracing si sceglie a runtime tramite la variabile `TRACING_BACKEND`:

```ts
const TracingLive = Layer.unwrapEffect(
  Effect.gen(function* () {
    const backend = yield* TracingBackend

    if (backend === "otlp") {
      const endpoint = yield* OtlpEndpoint
      return NodeSdk.layer(() => ({
        resource: { serviceName: "envelope-encryption" },
        spanProcessor: new BatchSpanProcessor(
          new OTLPTraceExporter({ url: `${endpoint}/v1/traces` }),
        ),
      }))
    }

    return NodeSdk.layer(() => ({
      resource: { serviceName: "envelope-encryption" },
      spanProcessor: new SimpleSpanProcessor(new ConsoleSpanExporter()),
    }))
  }),
)
```

- `Layer.unwrapEffect` crea un Layer da un Effect — utile quando la costruzione
  del layer dipende da configurazione runtime
- `SimpleSpanProcessor` per console (esporta subito, sincrono)
- `BatchSpanProcessor` per OTLP (bufferizza e invia in batch, più efficiente)

### Gerarchia degli span

Quando esegui il programma, gli span si annidano automaticamente:

```
main
├── EnvelopeCrypto.encrypt
│   └── KmsClient.wrapDek
└── EnvelopeCrypto.decrypt
    └── KmsClient.unwrapDek
```

Ogni span cattura: durata, attributi, errori, e log come eventi.

---

## 7. Composizione con Layer

```ts
const MainLive = Layer.mergeAll(EnvelopeCrypto.Default, TracingLive)

Effect.runPromise(Effect.provide(program, MainLive))
```

- `Layer.mergeAll` combina più layer in uno solo
- `Effect.provide` fornisce tutte le dipendenze al programma
- Dopo `provide`, il tipo diventa `Effect<void, ..., never>` — nessuna
  dipendenza residua, pronto per l'esecuzione
- `Effect.runPromise` esegue l'effetto e ritorna una Promise

Regola d'oro: **un solo `Effect.provide` al bordo dell'applicazione**.
I servizi interni non fanno mai `provide` — dichiarano solo le dipendenze.

---

## 8. Esecuzione

### Console (default)

```bash
bun effect-demo.ts
```

Gli span vengono stampati in console come oggetti JSON.

### OTLP (Jaeger)

```bash
TRACING_BACKEND=otlp bun effect-demo.ts
```

Oppure nel `.env`:

```env
TRACING_BACKEND=otlp
OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318
```

---

## Jaeger con Docker

### Avvio rapido

```bash
docker run -d --name jaeger \
  -p 16686:16686 \
  -p 4318:4318 \
  jaegertracing/all-in-one:latest
```

| Porta | Protocollo | Uso |
|-------|-----------|-----|
| `16686` | HTTP | UI web di Jaeger |
| `4318` | HTTP | Endpoint OTLP (quello che usa il nostro exporter) |

### Visualizzare le trace

1. Avvia Jaeger con il comando sopra
2. Imposta `TRACING_BACKEND=otlp` nel `.env`
3. Esegui `bun effect-demo.ts`
4. Apri http://localhost:16686
5. Nel dropdown "Service" seleziona **envelope-encryption**
6. Clicca "Find Traces"

Vedrai il waterfall diagram con tutti gli span annidati, i tempi di ogni
operazione, gli attributi (`kms.operation`, `dek.size`), e gli eventuali errori.

### Fermare Jaeger

```bash
docker stop jaeger && docker rm jaeger
```

---

## Confronto: prima e dopo

| Aspetto | `index.ts` (vanilla) | `effect-demo.ts` (Effect) |
|---------|---------------------|--------------------------|
| Config | `process.env ?? "default"` | `Config.string().pipe(Config.withDefault())` |
| Errori | `throw new Error()` | `Schema.TaggedError` nel type system |
| DI | variabili globali | `Effect.Service` + `Layer` |
| Tracing | nessuno | `Effect.fn` + `Effect.withSpan` + OpenTelemetry |
| Logging | `console.log` | `Effect.logInfo/Debug` (strutturato, correlato agli span) |
| Composizione | `async/await` imperativo | `Effect.gen` + `yield*` (lazy, componibile) |
| Testabilità | mock globali | sostituisci il Layer con uno di test |
