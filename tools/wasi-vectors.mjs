import { readFile } from 'node:fs/promises';
import { WASI } from 'node:wasi';
const [wasmPath, outDir] = process.argv.slice(2);
const wasi = new WASI({ version: 'preview1', args: ['yugen-vectors', '/out'], preopens: { '/out': outDir } });
const mod = await WebAssembly.compile(await readFile(wasmPath));
const inst = await WebAssembly.instantiate(mod, wasi.getImportObject());
wasi.start(inst);
