// Usage: node encrypt.cjs <passphrase>
// Reads trips.js, encrypts the TRIPS array, writes data.enc (AES-256-GCM, PBKDF2-SHA256 200k).
const fs = require("fs");
const crypto = require("crypto");
const path = require("path");

const pass = process.argv[2];
if (!pass) { console.error("usage: node encrypt.cjs <passphrase>"); process.exit(1); }

const src = fs.readFileSync(path.join(__dirname, "trips.js"), "utf8");
let early = [];
const earlyPath = path.join(__dirname, "trips-early.js");
if (fs.existsSync(earlyPath)) {
  early = new Function(fs.readFileSync(earlyPath, "utf8") + "; return TRIPS_EARLY;")();
}
const trips = [...early, ...new Function(src + "; return TRIPS;")()];
const plain = Buffer.from(JSON.stringify(trips), "utf8");

const salt = crypto.randomBytes(16);
const iv = crypto.randomBytes(12);
const key = crypto.pbkdf2Sync(pass, salt, 200000, 32, "sha256");
const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
const ct = Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()]);

fs.writeFileSync(path.join(__dirname, "data.enc"), JSON.stringify({
  salt: salt.toString("base64"),
  iv: iv.toString("base64"),
  ct: ct.toString("base64")
}));
console.log(`data.enc written: ${trips.length} trips, ${ct.length} bytes ciphertext`);
