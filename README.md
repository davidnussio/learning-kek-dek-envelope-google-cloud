# KEK-DEK — Envelope Encryption con Google Cloud KMS

Tutorial completo su come implementare la **envelope encryption** (cifratura a busta) usando Google Cloud KMS come custode della chiave master (KEK) e AES-256-GCM per cifrare i dati localmente con una chiave effimera (DEK).

## Indice

- [Concetti chiave](#concetti-chiave)
- [Architettura](#architettura)
- [Prerequisiti](#prerequisiti)
- [Configurazione](#configurazione)
- [Setup Google Cloud KMS](#setup-google-cloud-kms)
- [Installazione](#installazione)
- [Come funziona il codice](#come-funziona-il-codice)
  - [Cifratura (encrypt)](#cifratura-encrypt)
  - [Decifratura (decrypt)](#decifratura-decrypt)
- [Struttura del record cifrato](#struttura-del-record-cifrato)
- [Sicurezza e best practice](#sicurezza-e-best-practice)
- [Rotazione delle chiavi](#rotazione-delle-chiavi)
  - [Cosa succede quando ruoti il KEK](#cosa-succede-quando-ruoti-il-kek)
  - [Rotazione automatica](#rotazione-automatica)
  - [Rotazione manuale](#rotazione-manuale)
  - [Re-encryption dei vecchi record](#re-encryption-dei-vecchi-record)
- [Esecuzione](#esecuzione)

---

## Concetti chiave

| Termine | Significato |
|---|---|
| **KEK** (Key Encryption Key) | La chiave master che vive **esclusivamente** dentro Google Cloud KMS. Non esce mai dal servizio. Serve solo per wrappare/unwrappare il DEK. |
| **DEK** (Data Encryption Key) | La chiave effimera generata localmente (32 byte = 256 bit) usata per cifrare i dati veri e propri. Dopo l'uso viene azzerata dalla memoria. |
| **Envelope Encryption** | Pattern in cui i dati vengono cifrati con un DEK locale, e il DEK stesso viene cifrato (wrappato) con un KEK remoto. Nel DB salvi solo il DEK wrappato + i dati cifrati. |
| **AES-256-GCM** | Algoritmo di cifratura simmetrica autenticata. "256" = lunghezza chiave in bit, "GCM" = Galois/Counter Mode (fornisce sia confidenzialità che integrità). |
| **IV** (Initialization Vector) | Vettore di inizializzazione: 12 byte casuali usati per rendere ogni cifratura unica anche con la stessa chiave. Senza IV, due plaintext identici produrrebbero lo stesso ciphertext, rompendo la sicurezza. |
| **Auth Tag** | Tag di autenticazione (16 byte) generato da GCM. Garantisce che il ciphertext non sia stato manomesso. Se qualcuno modifica anche un solo bit del ciphertext, la decifratura fallisce. |
| **Wrapped DEK** | Il DEK cifrato dal KEK tramite KMS. È l'unica forma in cui il DEK viene persistito (nel DB). Senza accesso a KMS, è inutilizzabile. |

---

## Architettura

### Panoramica generale

```mermaid
graph TB
    subgraph "Google Cloud KMS"
        KEK["🔐 KEK<br/><i>Key Encryption Key</i><br/>Non esce MAI da KMS"]
    end

    subgraph "La tua applicazione"
        DEK["🔑 DEK<br/><i>Data Encryption Key</i><br/>Generato localmente, effimero"]
        ENC["🔒 AES-256-GCM<br/>Cifratura/Decifratura dati"]
    end

    subgraph "Database"
        REC["💾 EncryptedRecord<br/>ciphertext + iv + authTag<br/>+ wrappedDek + kekVersion"]
    end

    KEK -- "wrap/unwrap DEK" --> DEK
    DEK -- "cifra/decifra dati" --> ENC
    ENC -- "salva record" --> REC
```

### Flusso di cifratura

```mermaid
sequenceDiagram
    participant App as 🖥️ Applicazione
    participant Crypto as 🔧 Node.js Crypto
    participant KMS as ☁️ Google Cloud KMS
    participant DB as 💾 Database

    Note over App: L'utente vuole cifrare un segreto

    App->>Crypto: 1. Genera DEK (32 byte casuali)
    Crypto-->>App: DEK in chiaro

    App->>KMS: 2. Wrappa il DEK con il KEK
    Note over KMS: Il KEK non esce mai da KMS.<br/>KMS cifra il DEK internamente.
    KMS-->>App: Wrapped DEK (DEK cifrato)

    App->>Crypto: 3. Genera IV (12 byte casuali)
    Crypto-->>App: IV

    App->>Crypto: 4. Cifra plaintext con AES-256-GCM (DEK + IV)
    Crypto-->>App: Ciphertext + Auth Tag

    Note over App: 5. Zero-fill del DEK in memoria 🗑️

    App->>DB: 6. Salva EncryptedRecord
    Note over DB: ciphertext, iv, authTag,<br/>wrappedDek, kekVersion
```

### Flusso di decifratura

```mermaid
sequenceDiagram
    participant App as 🖥️ Applicazione
    participant Crypto as 🔧 Node.js Crypto
    participant KMS as ☁️ Google Cloud KMS
    participant DB as 💾 Database

    App->>DB: 1. Leggi EncryptedRecord
    DB-->>App: ciphertext, iv, authTag, wrappedDek, kekVersion

    App->>KMS: 2. Unwrappa il DEK (invia wrappedDek)
    Note over KMS: KMS decifra il wrappedDek<br/>usando il KEK interno
    KMS-->>App: DEK in chiaro

    App->>Crypto: 3. Decifra ciphertext con AES-256-GCM (DEK + IV + authTag)
    Note over Crypto: Se authTag non corrisponde → errore!<br/>I dati sono stati manomessi.
    Crypto-->>App: Plaintext originale

    Note over App: 4. Zero-fill del DEK in memoria 🗑️
```

### Cosa viene salvato nel DB vs cosa resta in KMS

```mermaid
graph LR
    subgraph "☁️ Google Cloud KMS (mai esposto)"
        KEK["KEK — chiave master"]
    end

    subgraph "💾 Database (persistito)"
        CT["ciphertext (base64)"]
        IV["iv (base64)"]
        AT["authTag (base64)"]
        WD["wrappedDek (base64)"]
        KV["kekVersion (resource path)"]
    end

    subgraph "🗑️ Memoria (effimero, poi azzerato)"
        DEK["DEK in chiaro"]
    end

    KEK -. "protegge" .-> WD
    DEK -. "cifra" .-> CT
    DEK -. "genera" .-> AT
```

---

## Prerequisiti

- [Bun](https://bun.com) v1.3.11+
- Un progetto Google Cloud con billing attivo
- `gcloud` CLI installata e autenticata (`gcloud auth application-default login`)
- Permessi IAM: `roles/cloudkms.cryptoKeyEncrypterDecrypter` sul service account o utente

---

## Configurazione

Il progetto usa variabili d'ambiente per tutta la configurazione KMS. Copia il template e personalizza i valori:

```bash
cp .env.example .env
```

| Variabile | Default | Descrizione |
|---|---|---|
| `GCP_PROJECT` | `my-project` | ID del progetto Google Cloud |
| `GCP_LOCATION` | `europe-west6` | Region KMS (Zurigo — ideale per dati EU/CH) |
| `KMS_KEYRING` | `envelope-keyring` | Nome del Key Ring |
| `KMS_KEY` | `envelope-kek` | Nome della chiave KEK |

Il resource path completo viene costruito automaticamente nel codice:

```
projects/$GCP_PROJECT/locations/$GCP_LOCATION/keyRings/$KMS_KEYRING/cryptoKeys/$KMS_KEY
```

Nel codice:

```typescript
const GCP_PROJECT = process.env.GCP_PROJECT ?? "my-project";
const GCP_LOCATION = process.env.GCP_LOCATION ?? "europe-west6";
const KMS_KEYRING = process.env.KMS_KEYRING ?? "envelope-keyring";
const KMS_KEY     = process.env.KMS_KEY     ?? "envelope-kek";

const KEK_RESOURCE = `projects/${GCP_PROJECT}/locations/${GCP_LOCATION}/keyRings/${KMS_KEYRING}/cryptoKeys/${KMS_KEY}`;
```

---

## Setup Google Cloud KMS

Nei comandi seguenti, le variabili `$KMS_KEYRING`, `$KMS_KEY`, `$GCP_LOCATION` e `$GCP_PROJECT` corrispondono a quelle definite nel file `.env`. Puoi esportarle nella shell prima di eseguire i comandi:

```bash
source .env
export GCP_PROJECT GCP_LOCATION KMS_KEYRING KMS_KEY
```

### 1. Crea il Key Ring

Il Key Ring è un contenitore logico per le chiavi. Una volta creato, non può essere eliminato (ma le chiavi al suo interno possono essere disabilitate/distrutte).

```bash
gcloud kms keyrings create $KMS_KEYRING \
  --location $GCP_LOCATION \
  --project $GCP_PROJECT
```

- `--location europe-west6` → Zurigo, Svizzera (default). Ideale per dati soggetti a normative europee/svizzere sulla residenza dei dati.

### 2. Crea la chiave KEK

```bash
gcloud kms keys create $KMS_KEY \
  --keyring $KMS_KEYRING \
  --location $GCP_LOCATION \
  --purpose encryption \
  --project $GCP_PROJECT
```

- `--purpose encryption` → chiave simmetrica per encrypt/decrypt (SYMMETRIC_ENCRYPT). È il tipo giusto per envelope encryption.

### 3. Verifica la chiave

```bash
gcloud kms keys describe $KMS_KEY \
  --keyring $KMS_KEYRING \
  --location $GCP_LOCATION \
  --project $GCP_PROJECT
```

Output atteso:

```
createTime: '2025-...'
destroyScheduledDuration: 2592000s
name: projects/<GCP_PROJECT>/locations/<GCP_LOCATION>/keyRings/<KMS_KEYRING>/cryptoKeys/<KMS_KEY>
primary:
  algorithm: GOOGLE_SYMMETRIC_ENCRYPTION
  createTime: '2025-...'
  generateTime: '2025-...'
  name: .../cryptoKeyVersions/1
  protectionLevel: SOFTWARE
  state: ENABLED
purpose: ENCRYPT_DECRYPT
versionTemplate:
  algorithm: GOOGLE_SYMMETRIC_ENCRYPTION
  protectionLevel: SOFTWARE
```

### Gerarchia risorse KMS

```mermaid
graph TD
    P["📁 Project<br/><code>$GCP_PROJECT</code>"] --> L["📍 Location<br/><code>$GCP_LOCATION</code>"]
    L --> KR["🔗 Key Ring<br/><code>$KMS_KEYRING</code>"]
    KR --> CK["🔐 Crypto Key (KEK)<br/><code>$KMS_KEY</code><br/>purpose: ENCRYPT_DECRYPT"]
    CK --> V1["🔑 Version 1<br/><i>ENABLED — primary</i>"]
    CK --> V2["🔑 Version 2<br/><i>(dopo rotazione)</i>"]

    style V1 fill:#2d6,stroke:#333,color:#fff
    style V2 fill:#aaa,stroke:#333,color:#fff
```

---

## Installazione

```bash
bun install
```

Questo installa `@google-cloud/kms`, il client ufficiale per Google Cloud KMS.

---

## Come funziona il codice

### Cifratura (`encrypt`)

```typescript
export async function encrypt(plaintext: string): Promise<EncryptedRecord> {
  // 1. Genera il DEK localmente — 32 byte casuali (256 bit)
  const dek = crypto.randomBytes(32);
```

`crypto.randomBytes(32)` usa il CSPRNG (Cryptographically Secure Pseudo-Random Number Generator) del sistema operativo. 32 byte = 256 bit, la dimensione richiesta da AES-256.

```typescript
  // 2. Chiedi a KMS di wrappare (cifrare) il DEK con il KEK
  const [encryptResponse] = await kms.encrypt({
    name: KEK_RESOURCE,
    plaintext: dek,
  });
  const wrappedDekBuffer = encryptResponse.ciphertext;
```

Qui il DEK in chiaro viene inviato a KMS via gRPC (canale TLS). KMS lo cifra con il KEK interno e restituisce il "wrapped DEK". Il KEK non lascia mai KMS.

```typescript
  // 3. Cifra i dati con il DEK locale (AES-256-GCM)
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(ALGORITHM, dek, iv);
  const ciphertext = Buffer.concat([
    cipher.update(plaintext, "utf8"),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();
```

Dettaglio su ogni componente:

- **`iv` (Initialization Vector)** — 12 byte (96 bit) casuali. GCM richiede esattamente 96 bit di IV. L'IV rende ogni operazione di cifratura unica: anche cifrando lo stesso plaintext con la stessa chiave, il ciphertext sarà diverso ogni volta. L'IV non è segreto e viene salvato in chiaro nel record.

- **`createCipheriv`** — Crea un cifrario AES-256-GCM con il DEK come chiave e l'IV come vettore di inizializzazione.

- **`cipher.update` + `cipher.final`** — Cifra il plaintext in streaming. `update` processa i dati, `final` chiude il cifrario e produce gli ultimi byte.

- **`authTag` (Authentication Tag)** — 16 byte generati automaticamente da GCM. È una firma crittografica del ciphertext. Durante la decifratura, se il ciphertext è stato modificato (anche di un solo bit), il tag non corrisponderà e la decifratura fallirà con un errore. Questo protegge da attacchi di tipo tampering.

```typescript
  // 4. Zero-fill del DEK
  dek.fill(0);
```

Sovrascrive il DEK in memoria con zeri. Riduce la finestra temporale in cui la chiave è esposta in RAM (difesa contro memory dump, cold boot attack, ecc.).

```typescript
  // 5. Restituisce il record da salvare nel DB
  return {
    ciphertext: ciphertext.toString("base64"),
    iv: iv.toString("base64"),
    authTag: authTag.toString("base64"),
    wrappedDek: Buffer.from(wrappedDekBuffer).toString("base64"),
    kekVersion: KEK_RESOURCE,
  };
}
```

Tutto viene codificato in base64 per essere facilmente salvato in un DB (JSON, colonne text, ecc.).

---

### Decifratura (`decrypt`)

```typescript
export async function decrypt(record: EncryptedRecord): Promise<string> {
  const { ciphertext, iv, authTag, wrappedDek, kekVersion } = record;
```

Legge tutti i campi dal record salvato nel DB.

```typescript
  // 1. KMS decifra il wrappedDek → restituisce il DEK in chiaro
  const [decryptResponse] = await kms.decrypt({
    name: kekVersion,
    ciphertext: Buffer.from(wrappedDek, "base64"),
  });
  const dek = Buffer.from(decryptResponse.plaintext);
```

Invia il wrapped DEK a KMS. KMS usa il KEK per decifrarlo e restituisce il DEK originale in chiaro. Nota: `kekVersion` viene letto dal record, così se in futuro ruoti il KEK, i vecchi record continuano a funzionare perché puntano alla versione corretta.

```typescript
  // 2. Decifra i dati con il DEK recuperato
  const decipher = crypto.createDecipheriv(
    ALGORITHM,
    dek,
    Buffer.from(iv, "base64"),
  );
  decipher.setAuthTag(Buffer.from(authTag, "base64"));
```

- **`createDecipheriv`** — Crea il decifrario con lo stesso algoritmo, DEK e IV usati in fase di cifratura.
- **`setAuthTag`** — Imposta il tag di autenticazione. Se il ciphertext è stato alterato, `decipher.final()` lancerà un errore `Unsupported state or unable to authenticate data`.

```typescript
  const plaintext =
    decipher.update(Buffer.from(ciphertext, "base64"), undefined, "utf8") +
    decipher.final("utf8");

  // 3. Zero-fill del DEK
  dek.fill(0);

  return plaintext;
}
```

Il plaintext viene ricostruito e il DEK viene immediatamente azzerato.

---

## Struttura del record cifrato

L'interfaccia `EncryptedRecord` rappresenta ciò che salvi nel database:

```typescript
interface EncryptedRecord {
  ciphertext: string;   // I dati cifrati (base64)
  iv: string;           // Initialization Vector — 12 byte (base64)
  authTag: string;      // Tag di autenticazione GCM — 16 byte (base64)
  wrappedDek: string;   // DEK cifrato dal KEK via KMS (base64)
  kekVersion: string;   // Resource path del KEK usato (per rotazione)
}
```

```mermaid
graph TD
    subgraph EncryptedRecord
        CT["<b>ciphertext</b><br/>I tuoi dati cifrati con AES-256-GCM.<br/>Inutile senza il DEK."]
        IV["<b>iv</b><br/>12 byte casuali. Rende unica<br/>ogni cifratura. Non è segreto."]
        AT["<b>authTag</b><br/>16 byte. Garantisce che il<br/>ciphertext non sia stato alterato."]
        WD["<b>wrappedDek</b><br/>Il DEK cifrato dal KEK.<br/>Solo KMS può decifrarlo."]
        KV["<b>kekVersion</b><br/>Path della chiave KMS usata.<br/>Supporta la rotazione del KEK."]
    end

    style CT fill:#e74c3c,stroke:#333,color:#fff
    style IV fill:#3498db,stroke:#333,color:#fff
    style AT fill:#2ecc71,stroke:#333,color:#fff
    style WD fill:#9b59b6,stroke:#333,color:#fff
    style KV fill:#f39c12,stroke:#333,color:#fff
```

---

## Sicurezza e best practice

```mermaid
graph LR
    subgraph "✅ Cosa fa bene questo codice"
        A["KEK mai esposto<br/>(resta in KMS)"]
        B["DEK effimero<br/>(zero-fill dopo l'uso)"]
        C["IV unico per ogni cifratura<br/>(12 byte casuali)"]
        D["Auth Tag verifica integrità<br/>(anti-tampering)"]
        E["kekVersion nel record<br/>(supporta rotazione KEK)"]
    end
```

- Il **KEK non lascia mai KMS** — anche se un attaccante ottiene accesso al DB, ha solo wrapped DEK inutilizzabili senza accesso a KMS.
- Il **DEK viene azzerato** (`dek.fill(0)`) subito dopo l'uso — minimizza l'esposizione in memoria.
- **IV casuale per ogni cifratura** — impedisce pattern analysis. Due cifrature dello stesso plaintext producono ciphertext diversi.
- **GCM fornisce autenticazione** — il tag garantisce che nessuno abbia modificato il ciphertext. È cifratura autenticata (AEAD: Authenticated Encryption with Associated Data).
- **`kekVersion` salvato nel record** — quando ruoti il KEK in KMS, i vecchi record continuano a funzionare perché sanno quale versione del KEK è stata usata per wrappare il loro DEK.

---

## Rotazione delle chiavi

La rotazione è il processo con cui si genera una nuova versione del KEK in KMS. La vecchia versione resta disponibile per decifrare i dati esistenti, ma tutte le nuove operazioni di cifratura useranno la nuova versione (la "primary").

### Cosa succede quando ruoti il KEK

Quando ruoti il KEK, KMS crea una nuova **key version** e la imposta come **primary**. Questo ha un impatto preciso sull'envelope encryption:

```mermaid
sequenceDiagram
    participant App as 🖥️ Applicazione
    participant KMS as ☁️ Google Cloud KMS

    Note over KMS: KEK ha 2 versioni:<br/>v1 (vecchia) + v2 (primary, nuova)

    rect rgb(220, 240, 220)
        Note over App,KMS: NUOVA cifratura → usa v2 automaticamente
        App->>KMS: encrypt(dek) con name=".../cryptoKeys/$KMS_KEY"
        Note over KMS: KMS usa la primary (v2)<br/>per wrappare il DEK
        KMS-->>App: wrappedDek (cifrato con v2)
    end

    rect rgb(240, 230, 210)
        Note over App,KMS: DECIFRATURA vecchio record → v1 ancora funziona
        App->>KMS: decrypt(wrappedDek) con name=".../cryptoKeys/$KMS_KEY"
        Note over KMS: KMS riconosce automaticamente<br/>che il wrappedDek è stato cifrato<br/>con v1 e usa v1 per decifrarlo
        KMS-->>App: DEK in chiaro ✅
    end
```

Il punto chiave: **non devi fare nulla nel codice applicativo**. KMS gestisce tutto internamente:

- Quando chiami `kms.encrypt()` con il resource path della chiave (senza specificare una versione), KMS usa sempre la **primary version** (la più recente).
- Quando chiami `kms.decrypt()`, KMS ispeziona il ciphertext (il wrapped DEK contiene metadata sulla versione usata) e usa automaticamente la versione corretta per decifrarlo.

Ecco perché nel codice il campo `kekVersion` salva il path della chiave (`.../cryptoKeys/$KMS_KEY`) e non della versione specifica (`.../cryptoKeyVersions/1`): KMS sa già quale versione ha usato guardando il wrapped DEK.

### Ciclo di vita delle versioni

```mermaid
stateDiagram-v2
    [*] --> ENABLED: Creazione / Rotazione
    ENABLED --> PRIMARY: Impostata come primary
    PRIMARY --> ENABLED: Nuova rotazione<br/>(un'altra versione diventa primary)
    ENABLED --> DISABLED: Disabilitazione manuale
    DISABLED --> ENABLED: Riabilitazione
    DISABLED --> SCHEDULED_FOR_DESTRUCTION: Richiesta distruzione
    ENABLED --> SCHEDULED_FOR_DESTRUCTION: Richiesta distruzione
    SCHEDULED_FOR_DESTRUCTION --> ENABLED: Ripristino (entro 30gg)
    SCHEDULED_FOR_DESTRUCTION --> DESTROYED: Dopo 30 giorni
    DESTROYED --> [*]

    note right of DESTROYED
        Irreversibile.
        I dati cifrati con questa
        versione sono persi per sempre.
    end note
```

| Stato | Può cifrare? | Può decifrare? | Note |
|---|---|---|---|
| **ENABLED + PRIMARY** | ✅ (usata di default) | ✅ | La versione attiva per nuove cifrature |
| **ENABLED** (non primary) | ✅ (solo se specificata esplicitamente) | ✅ | Vecchie versioni, ancora funzionanti |
| **DISABLED** | ❌ | ❌ | Temporaneamente disattivata, riattivabile |
| **SCHEDULED_FOR_DESTRUCTION** | ❌ | ❌ | Hai ~30 giorni per ripristinarla |
| **DESTROYED** | ❌ | ❌ | Irreversibile. Dati persi. |

### Rotazione automatica

La best practice è configurare la rotazione automatica. KMS creerà una nuova versione primary a intervalli regolari senza intervento manuale.

```bash
gcloud kms keys update $KMS_KEY \
  --keyring $KMS_KEYRING \
  --location $GCP_LOCATION \
  --project $GCP_PROJECT \
  --rotation-period 90d \
  --next-rotation-time "2025-07-01T00:00:00Z"
```

- `--rotation-period 90d` → nuova versione ogni 90 giorni. Google consiglia almeno una volta all'anno; per dati sensibili, 90 giorni è un buon compromesso.
- `--next-rotation-time` → quando avverrà la prossima rotazione. Le successive saranno ogni `rotation-period` da quella data.

Per verificare la configurazione:

```bash
gcloud kms keys describe $KMS_KEY \
  --keyring $KMS_KEYRING \
  --location $GCP_LOCATION \
  --project $GCP_PROJECT \
  --format "yaml(rotationPeriod,nextRotationTime,primary)"
```

### Rotazione manuale

Se hai bisogno di ruotare immediatamente (es. sospetto di compromissione):

```bash
gcloud kms keys versions create \
  --key $KMS_KEY \
  --keyring $KMS_KEYRING \
  --location $GCP_LOCATION \
  --project $GCP_PROJECT \
  --primary
```

Il flag `--primary` imposta subito la nuova versione come primary. Tutte le nuove chiamate a `kms.encrypt()` useranno questa versione.

Per verificare le versioni esistenti:

```bash
gcloud kms keys versions list \
  --key $KMS_KEY \
  --keyring $KMS_KEYRING \
  --location $GCP_LOCATION \
  --project $GCP_PROJECT
```

### Re-encryption dei vecchi record

Dopo una rotazione, i vecchi record nel DB continuano a funzionare perché KMS sa decifrare i wrapped DEK con le vecchie versioni. Tuttavia, in alcuni scenari potresti voler re-cifrare i vecchi record con la nuova versione del KEK:

- **Compliance** — alcune normative richiedono che tutti i dati siano protetti dalla versione più recente della chiave.
- **Decommissioning** — vuoi disabilitare/distruggere una vecchia versione del KEK, ma prima devi assicurarti che nessun record la usi ancora.
- **Crypto-shredding** — vuoi poter distruggere una versione del KEK per rendere irrecuperabili i dati cifrati con essa.

Il flusso di re-encryption:

```mermaid
sequenceDiagram
    participant App as 🖥️ Applicazione
    participant KMS as ☁️ Google Cloud KMS
    participant DB as 💾 Database

    App->>DB: 1. Leggi record con vecchio wrappedDek
    DB-->>App: EncryptedRecord (wrappedDek cifrato con KEK v1)

    App->>KMS: 2. Decifra wrappedDek (KMS usa KEK v1)
    KMS-->>App: DEK in chiaro

    App->>KMS: 3. Re-cifra lo stesso DEK (KMS usa KEK v2, la nuova primary)
    KMS-->>App: Nuovo wrappedDek (cifrato con KEK v2)

    App->>DB: 4. Aggiorna il record con il nuovo wrappedDek
    Note over DB: Il ciphertext, iv e authTag<br/>restano invariati!<br/>Solo wrappedDek cambia.

    Note over App: 5. Zero-fill del DEK in memoria 🗑️
```

Il punto importante: durante la re-encryption **non devi decifrare e ri-cifrare i dati**. Devi solo ri-wrappare il DEK. Il ciphertext, l'IV e l'auth tag restano identici perché il DEK non cambia — cambia solo il "contenitore" (il wrapping) del DEK.

In codice, la funzione `rekeyRecord` è già inclusa in `index.ts`:

```typescript
export async function rekeyRecord(record: EncryptedRecord): Promise<EncryptedRecord> {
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
    name: KEK_RESOURCE, // usa sempre la primary corrente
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
```

Una volta che tutti i record sono stati re-cifrati con la nuova versione, puoi disabilitare o distruggere la vecchia:

```bash
# Disabilita (reversibile)
gcloud kms keys versions disable 1 \
  --key $KMS_KEY \
  --keyring $KMS_KEYRING \
  --location $GCP_LOCATION \
  --project $GCP_PROJECT

# Distruggi (irreversibile dopo ~30 giorni)
gcloud kms keys versions destroy 1 \
  --key $KMS_KEY \
  --keyring $KMS_KEYRING \
  --location $GCP_LOCATION \
  --project $GCP_PROJECT
```

> ⚠️ **Attenzione**: prima di distruggere una versione, assicurati al 100% che nessun record nel DB usi ancora quella versione come `kekVersion`. Una volta distrutta, quei dati sono persi per sempre.

---

## Esecuzione

```bash
bun run index.ts
```

Il progetto è stato creato con `bun init` in bun v1.3.11. [Bun](https://bun.com) è un runtime JavaScript all-in-one veloce.
