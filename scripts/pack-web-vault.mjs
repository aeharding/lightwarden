/**
 * Zero-dependency deterministic POSIX ustar .tar.gz builder for Lightwarden /web-vault.
 * Guarantees bit-for-bit identical output across Linux, macOS, and Windows:
 *   - LC_ALL=C byte-sorted entries
 *   - Fixed uid/gid 0, normalized modes (0644 files, 0755 dirs)
 *   - Fixed mtime from SOURCE_DATE_EPOCH (default 0)
 *   - Normalized gzip header (mtime=0, OS=Unix 0x03)
 *
 * Usage: node scripts/pack-web-vault.mjs <srcDir> <outFile>
 */
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

const [, , srcDirArg, outFileArg] = process.argv;
if (!srcDirArg || !outFileArg) {
  console.error("Usage: node scripts/pack-web-vault.mjs <srcDir> <outFile>");
  process.exit(1);
}

const srcDir = path.resolve(srcDirArg);
const outFile = path.resolve(outFileArg);
const mtime = Number.parseInt(process.env.SOURCE_DATE_EPOCH || "0", 10) || 0;

function writeOctal(buf, offset, length, value) {
  const str = value.toString(8).padStart(length - 1, "0");
  buf.write(str.slice(-(length - 1)), offset, length - 1, "ascii");
  buf[offset + length - 1] = 0;
}

function makeTarHeader(relName, size, isDir) {
  const header = Buffer.alloc(512, 0);
  const name = isDir ? `${relName.replace(/\/$/, "")}/` : relName;
  if (Buffer.byteLength(name) > 100) {
    throw new Error(`Tar entry name exceeds 100 bytes: ${name}`);
  }
  header.write(name, 0, 100, "utf8");
  writeOctal(header, 100, 8, isDir ? 0o755 : 0o644);
  writeOctal(header, 108, 8, 0); // uid
  writeOctal(header, 116, 8, 0); // gid
  writeOctal(header, 124, 12, isDir ? 0 : size);
  writeOctal(header, 136, 12, mtime);
  header.fill(0x20, 148, 156); // checksum placeholder spaces
  header[156] = isDir ? 0x35 : 0x30; // '5' dir, '0' regular file
  header.write("ustar\0", 257, 6, "ascii");
  header.write("00", 263, 2, "ascii");

  let sum = 0;
  for (let i = 0; i < 512; i++) sum += header[i];
  const chk = sum.toString(8).padStart(6, "0");
  header.write(chk, 148, 6, "ascii");
  header[154] = 0;
  header[155] = 0x20;
  return header;
}

function collectEntries(dir, prefix = "") {
  const entries = [];
  const names = fs
    .readdirSync(dir)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  for (const name of names) {
    const full = path.join(dir, name);
    const rel = prefix ? `${prefix}/${name}` : name;
    const st = fs.lstatSync(full);
    if (st.isDirectory()) {
      entries.push({ rel, full, isDir: true });
      entries.push(...collectEntries(full, rel));
    } else if (st.isFile()) {
      entries.push({ rel, full, isDir: false });
    }
  }
  return entries;
}

const chunks = [];
for (const entry of collectEntries(srcDir)) {
  if (entry.isDir) {
    chunks.push(makeTarHeader(entry.rel, 0, true));
  } else {
    const data = fs.readFileSync(entry.full);
    chunks.push(makeTarHeader(entry.rel, data.byteLength, false));
    chunks.push(data);
    const rem = data.byteLength % 512;
    if (rem !== 0) {
      chunks.push(Buffer.alloc(512 - rem, 0));
    }
  }
}
chunks.push(Buffer.alloc(1024, 0)); // end-of-archive zero blocks

const tarBuf = Buffer.concat(chunks);
const gzBuf = zlib.gzipSync(tarBuf, { level: 9 });
// Normalize gzip header: mtime=0, OS=Unix (0x03)
gzBuf.writeUInt32LE(0, 4);
gzBuf[9] = 0x03;

fs.mkdirSync(path.dirname(outFile), { recursive: true });
fs.writeFileSync(outFile, gzBuf);
