# Architecture

## Load order and scope

`src/index.html` loads the files in `src/js/` as classic scripts, in this order:

| File | Responsibility | RFC 4301 |
|---|---|---|
| `core/util.js` | DOM and data helpers | |
| `core/selectors.js` | IPv4 ranges, selector parsing, 5-dimensional boxes (local, remote, protocol, local port, remote port) | §4.4.1.1 |
| `core/packets.js` | Packet model and the tuple a gateway extracts from it | §4.4.1.1 |
| `core/state.js` | Gateways with default SPD and PAD, lab state, event helpers, `audit()` | §9 |
| `engine/spd.js` | Ordered lookup, overlap detection, decorrelation, SPD-S/O/I caches | §4.4.1, App. B |
| `engine/sad.js` | SAD entries, ESP/AH sizing, anti-replay window | §4.4.2 |
| `engine/ike.js` | Simplified IKEv2, PAD checks, narrowing, rekey and delete | §4.4.3, §4.5 |
| `engine/outbound.js` | Protected → unprotected processing | §5.1, §5.1.1, §5.1.2.1, §7, §8 |
| `engine/network.js` | Router: TTL, link MTU, DF, ECN marking, routing | §8 |
| `engine/inbound.js` | Unprotected → protected processing, ICMP policy | §5.2, §6, §7.3 |
| `engine/clock.js` | SA lifetimes and PMTU aging | §4.4.2.1, §8.2.2 |
| `app/playback.js` | Job queue and animated replay | |
| `app/scenarios.js` | Attacker actions and guided scenarios | |
| `ui/*.js` | Topology, renderers, composer, database editors | |
| `main.js` | Initial render and the `window.__lab` test hook | |

Top-level `const`, `let` and `function` declarations in classic scripts share one global scope, so later files use what earlier files declare. Keep the order in `index.html` when adding a file. `tests/ui.test.js` checks that every file in `src/js` is listed.

## How a packet is processed

1. A control calls `job(title, fn)`. The queue runs one job at a time.
2. `fn` runs the engine synchronously, for example `sendFrom(packet, 'hA')`. The engine updates the SPD caches, SAD, IKE SAs and audit log immediately. It also pushes events into `EV`: `seg` (an animation hop), `tr` (a trace line tagged with an RFC section) and `pk` (a packet snapshot for the inspector).
3. `play()` replays those events: it animates each hop and appends trace lines as it goes. Then everything is re-rendered.

The engine never touches the DOM, so tests can run it headless and inspect state directly.

## Tests

- `selectors.test.js` covers the selector maths. It includes a property test: for 2,000 random packets, the decorrelated SPD must choose the same entry as the ordered SPD.
- `scenarios.test.js` runs every scenario and checks the behaviour it claims to show, such as an audit event, a PMTU value or a number of Child SAs.
- `ui.test.js` loads the page at desktop and phone widths and exercises the composer, the SPD editor and the clock.

The tests load the real `src/index.html` in jsdom with reduced motion, so playback is instant. Remote fonts are stubbed out.
