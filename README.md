# signal-wwr

Resilient Signal Protocol repository, session stabilizer, PN/LID canonical lock manager, and key-store integrity guard for [`whatsapp-web-ruby`](https://github.com/KazeDevID/whatsapp-web-ruby) and `baileys-rec`.

## Key Features

- **Canonical PN <-> LID Lock Manager (`IdentityLockManager`)**: Serializes Signal operations across Phone Number (`@s.whatsapp.net`) and LID (`@lid`) aliases under one mutex to eliminate `Bad MAC` and ratchet `MessageCounterError` under concurrent message traffic.
- **Session & SenderKey Integrity Guard (`SessionIntegrityGuard` + `createResilientKeyStore`)**: Validates `SessionRecord` and `SenderKeyRecord` payloads on read/write, filters corrupted auth blobs, and prunes bloated `previousStates` to keep `auth_info` fast and reliable.
- **Auto-Healing Decrypt Stabilizer (`DecryptStabilizer`)**: Classifies Signal errors (`bad_mac`, `counter_desync`, `no_session`, `identity_mismatch`), falls back across PN/LID session aliases, and cleanly resets broken sessions on threshold so WhatsApp retry receipts recover E2EE smoothly.
- **JSON <-> Buffer Proto Bridge (`hydrateProtoBuffers` / `serializeProtoBuffers`)**: Enables lossless binary buffer fields (`jpegThumbnail`, `messageSecret`, `mediaKey`, `fileSha256`) across JSON-RPC bridges.
- **Drop-in `makeWASocket` Integration**: Plugs directly into `makeWASocket({ makeSignalRepository })` or runs standalone with `libsignal`.

## Installation

```bash
npm install github:KazeDevID/signal-wwr
```

## Usage with `baileys-rec`

```js
import makeWASocket, { DEFAULT_CONNECTION_CONFIG } from "baileys-rec";
import { createSignalRepository } from "signal-wwr";

const sock = makeWASocket({
  auth,
  makeSignalRepository: createSignalRepository({
    baseMakeSignalRepository: DEFAULT_CONNECTION_CONFIG.makeSignalRepository,
    autoRepairThreshold: 2,
    onSessionRepair: (info) => console.warn("Session repaired:", info)
  })
});
```

## Testing

```bash
npm test
```

## License

MIT — KazeDevID
