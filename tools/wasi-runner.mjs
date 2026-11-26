import { readFile } from 'node:fs/promises';
import { WASI } from 'node:wasi';
const [wasmPath, ...rest] = process.argv.slice(2);
const root = new URL("..", import.meta.url).pathname.replace(/\/$/, "");
const wasi = new WASI({ version: 'preview1', args: [wasmPath, ...rest], env: {}, preopens: { [root]: root }, returnOnExit: true });
const inst = await WebAssembly.instantiate(await WebAssembly.compile(await readFile(wasmPath)), wasi.getImportObject());
process.exitCode = wasi.start(inst);
