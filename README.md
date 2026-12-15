# IPsec RFC 4301 lab

[![CI](https://github.com/harshad1692/ipsec-rfc4301-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/harshad1692/ipsec-rfc4301-lab/actions/workflows/ci.yml)
[![Deploy](https://github.com/harshad1692/ipsec-rfc4301-lab/actions/workflows/pages.yml/badge.svg)](https://github.com/harshad1692/ipsec-rfc4301-lab/actions/workflows/pages.yml)

An interactive, in-browser simulator of the [RFC 4301](https://www.rfc-editor.org/rfc/rfc4301) security architecture for IP. Two security gateways each keep their own SPD, SAD and PAD. Send any packet and follow every decision the RFC makes about it, with each step tagged by section number.

**Live:** https://harshad1692.github.io/ipsec-rfc4301-lab/

## What it models

- **SPD (§4.4.1):** ordered PROTECT / BYPASS / DISCARD entries; ANY and OPAQUE values; populate-from-packet flags; overlap detection; Appendix B decorrelation; caching allowed only once the SPD is decorrelated.
- **SAD (§4.4.2):** SPIs, sequence counters and overflow, anti-replay window, lifetimes by time and bytes, DF / DSCP / ECN handling, path MTU, stateful fragment checking.
- **PAD (§4.4.3):** peer IDs, pre-shared keys, and which addresses a peer may claim, checked before the SPD.
- **Processing:** outbound (§5.1) and inbound (§5.2), the IPv4 tunnel header (§5.1.2.1), ICMP (§6), fragments (§7), PMTU and DF (§8), and an audit log (§9).
- **IKEv2 (simplified):** IKE_SA_INIT, IKE_AUTH, CREATE_CHILD_SA, rekey, delete, narrowing, INVALID_SELECTORS.
- **25 guided scenarios**, an attacker on the router, a simulated clock, and generated strongSwan `swanctl.conf` files for both gateways.

The in-page **RFC 4301 coverage** table lists what is implemented, what is partial and what is left out (IPv6, multicast, nested SAs, certificate authentication, real cryptography).

## Project layout

```
.
├── src/                    # The site, deployed as-is to GitHub Pages
│   ├── index.html
│   ├── css/styles.css
│   └── js/                 # Classic scripts, loaded in order by index.html
│       ├── core/           # util, selectors, packets, state
│       ├── engine/         # spd, sad, ike, outbound, network, inbound, clock
│       ├── app/            # playback (job queue), scenarios
│       ├── ui/             # topology, render, composer, database
│       └── main.js
├── tests/                  # node:test + jsdom
│   ├── helpers/load-lab.js
│   ├── selectors.test.js   # selector maths, decorrelation property test
│   ├── scenarios.test.js   # every scenario, end to end
│   └── ui.test.js          # page structure and controls
├── scripts/serve.js        # zero-dependency local server
├── docs/ARCHITECTURE.md
└── .github/
    ├── workflows/ci.yml    # tests on PRs and branches (Node 22 and 24)
    ├── workflows/pages.yml # tests, then deploys main to GitHub Pages
    └── dependabot.yml
```

## Run it locally

Requires Node.js 22 or newer.

```bash
npm install
npm start          # http://localhost:8080
npm test
```

There is no build step. You can also open `src/index.html` directly in a browser.

## CI/CD

| Workflow | When it runs | What it does |
|---|---|---|
| `ci.yml` | Every pull request and every push to a branch other than `main` | Runs `npm test` on Node 22 and 24 |
| `pages.yml` | Every push to `main`, or manually | Runs `ci.yml`, then uploads `src/` and deploys it to GitHub Pages |

A failing test blocks the deploy. Dependabot opens weekly PRs for GitHub Actions and npm updates.

### One-time setup

1. Create the repository `ipsec-rfc4301-lab` on GitHub and push this code to `main`.
2. Go to **Settings → Pages → Build and deployment** and set **Source** to **GitHub Actions**.
3. Optional: under **Settings → Branches**, protect `main` and require the `Test (Node 22)` and `Test (Node 24)` checks.
4. Push to `main`, or run **Deploy to GitHub Pages** from the Actions tab. The site appears at the Live URL above.

## Adding a scenario

1. Add an entry to `SC` in `src/js/app/scenarios.js`.
2. Add a matching expectation to `EXPECT` in `tests/scenarios.test.js`. The suite fails if any scenario has no test.
3. If it covers a new RFC section, update `COV` in `src/js/ui/render.js`.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how the engine and the UI fit together.

## License

MIT
