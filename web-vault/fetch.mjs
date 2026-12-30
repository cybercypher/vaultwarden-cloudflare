// Puts the web vault into web-vault/build before a deploy. Does nothing when the wanted
// version is already there. To update, change VERSION and SHA256 together (the release
// page of bw_web_builds lists the checksum).
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const VERSION = '2026.1.1';
const SHA256 = '6baf5d1c829c2ce1bb4c714e08d18b1e13329c6b6a3187969a6d35f6c7ea0b5d';
const URL = `https://github.com/dani-garcia/bw_web_builds/releases/download/v${VERSION}/bw_web_v${VERSION}.tar.gz`;

const root = dirname(fileURLToPath(import.meta.url));
const marker = join(root, 'build', 'vw-version.json');
if (existsSync(marker) && JSON.parse(readFileSync(marker, 'utf8')).version === VERSION) process.exit(0);

const archive = join(root, 'tmp', `bw_web_v${VERSION}.tar.gz`);
const checksum = () => createHash('sha256').update(readFileSync(archive)).digest('hex');
mkdirSync(join(root, 'tmp'), { recursive: true });
if (!existsSync(archive) || checksum() !== SHA256) {
  console.log(`Downloading web vault ${VERSION}...`);
  const response = await fetch(URL);
  if (!response.ok) throw new Error(`Download failed: ${response.status} ${URL}`);
  writeFileSync(archive, Buffer.from(await response.arrayBuffer()));
}
if (checksum() !== SHA256) throw new Error(`Checksum mismatch for ${archive}; not extracting it`);

rmSync(join(root, 'build'), { recursive: true, force: true });
mkdirSync(join(root, 'build'));
// Relative paths: GNU tar would read "C:\..." as a remote host.
execFileSync('tar', ['-xzf', `tmp/bw_web_v${VERSION}.tar.gz`, '-C', 'build', '--strip-components=1'], { cwd: root });
console.log(`Web vault ${VERSION} ready.`);
