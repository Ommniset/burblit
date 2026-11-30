# Burblit

A web-based prototype for one-to-one end-to-end encrypted messaging, with
classical (X25519) and hybrid post-quantum (X25519 + ML-KEM-768) key
agreement. The relay forwards ciphertext and holds no key material.

Adam Ben Ahmed Belachi — 2233282

## Requirements

- Node.js 22 or later — developed on v24.15.0, verified on v22.22.0
- npm 10 or later
- A browser with WebAssembly and IndexedDB: Chrome 120+, Firefox 120+ or Edge 120+
- No database server needed; SQLite is embedded
- Roughly 400 MB of free disk space for dependencies

Windows, macOS and Linux. Developed on Windows 11.

## Install and run

```
npm install --ignore-scripts
npm run build
npm start
```

Then open <http://localhost:3000> in **two browser tabs**.

`--ignore-scripts` is required. `better-sqlite3` ships no install script of its
own, so npm falls back to its default behaviour for a package containing a
`binding.gyp` and attempts to compile it from source, which needs Python and a
C++ toolchain. The package already includes a prebuilt binary for every
supported platform, so that compilation step is unnecessary and skipping it
leaves the module fully functional.

If `npm run build` reports an esbuild platform error, run `npm rebuild esbuild`
and build again.

## Using it

1. In the first tab, enter a username and connect.
2. In the second tab, enter a different username and connect.
3. Type the other user's name as the recipient and send a message.

The indicator above the message box reports which key agreement is protecting
the conversation. The mode selector switches between `auto`, `hybrid` and
`x25519`; changing it clears existing sessions.

## Tests

```
npm test
```

77 tests across 7 files. Builds the project first, so run it after installing.

## Other commands

| Command | Does |
| --- | --- |
| `npm run build:prod` | Production build, minified, no source map |
| `npm run bench` | Classical vs hybrid timing and size benchmark |
| `npm run db:dump` | Prints the stored messages, to show they are ciphertext at rest |

## Notes

- The server listens on port 3000. Set `PORT` to change it.
- `burblit.db` is created on first run in the project root.
- TLS is off by default in development. The server is factored so that
  enabling it is a configuration change; see `createTransport()` in
  `src/server.ts`.
- Identity keys are stored in the browser's IndexedDB, per username. Clearing
  site data for `localhost:3000` resets all identities.
