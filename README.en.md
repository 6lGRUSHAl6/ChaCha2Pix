# ChaChaPix

> **[RU](README.md)** · [EN](README.en.md)

**ChaChaPix** is a utility and a small Kotlin library that encrypt an image into opaque colored noise and restore it back. Encryption and authentication use **XChaCha20-Poly1305**: the standard `ChaCha20-Poly1305` (RFC 8439) from the JDK, extended with a 24-byte nonce via our own HChaCha20 implementation (~30 lines of pure Kotlin). There are no third-party crypto libraries: the JDK also handles images, PBKDF2, and random number generation.

Instead of a "hidden" message, a regular PNG file is created that visually looks like TV static. It stores 3 bytes of data per pixel (R, G, B; alpha is always `255`). Restoration is only possible with the same key or password.

> The noise is naturally larger than the source: 640×640 pixels turn into 640×854, because one source pixel yields 4 ARGB bytes, while one noise pixel stores 3 bytes.

---

## Contents

- [What it does](#what-it-does)
- [Requirements](#requirements)
- [Build](#build)
- [Quick start](#quick-start)
- [CLI: all commands](#cli-all-commands)
- [Batch folder processing](#batch-folder-processing)
- [How it works](#how-it-works)
  - [Encryption pipeline](#encryption-pipeline)
  - [Container format](#container-format)
  - [Packing into PNG](#packing-into-png)
  - [Cryptographic scheme](#cryptographic-scheme)
- [Keys and passwords](#keys-and-passwords)
- [Integrity checks: what is actually verified](#integrity-checks-what-is-actually-verified)
- [Limitations and security](#limitations-and-security)
- [Tests](#tests)
- [Project structure](#project-structure)
- [Using as a library](#using-as-a-library)
- [Usage from Python](#usage-from-python)
- [License](#license)

---

## What it does

- Encrypt any format `ImageIO` can read (PNG, JPEG, BMP, GIF, etc.) into a lossless PNG.
- Restore **all four ARGB channels**, including alpha, without losing pixels.
- Work with a 256-bit key or a password via PBKDF2-HMAC-SHA256 (the iteration count is stored in the header).
- Authenticate the entire file with a Poly1305 tag — the header, ciphertext, and padding: a wrong key or any change to an RGB byte causes an error.
- Read files in the old format (version 1); new files are always created in version 2.
- Generate a random 192-bit nonce for every encryption.
- Keep no secret inside the file: the header contains only algorithm identifiers, KDF parameters, nonce, salt, and sizes.
- Process a whole folder in parallel (`enc-dir` / `dec-dir`, `Batch` API) — convenient for dozens or hundreds of files.
- Write batch results safely: to a temporary file with an atomic rename, no overwriting without `--force`, and a check that the input and output folders differ.
- Be called from Python via JPype without exposing the key in command-line arguments.

---

## Requirements

- **JDK 21** — set via `jvmToolchain(21)` in `build.gradle.kts`.
- Gradle **9.8.0** — downloaded automatically via `gradlew` / `gradlew.bat`.
- Kotlin **2.4.21** — pulled in by the Gradle plugin.
- Internet on the first run — to download the Gradle distribution and, if needed, a JDK via the foojay resolver.

There are no third-party dependencies; only `kotlin("test")` is used for tests. Calling from Python additionally requires `JPype1` (`pip install JPype1`) and an installed JDK.

---

## Build

```bash
./gradlew build
```

The build compiles the code and runs the tests. On Windows:

```bat
gradlew.bat build
```

To get a ready-to-run distribution without Gradle:

```bash
./gradlew installDist
build/install/ChaChaPix/bin/ChaChaPix key
```

On Windows:

```bat
gradlew.bat installDist
build\install\ChaChaPix\bin\ChaChaPix.bat key
```

To build just the JAR for use in another project or from Python:

```bash
./gradlew jar
# build/libs/ChaChaPix-1.0-SNAPSHOT.jar
```

---

## Quick start

In the commands below, `photo.jpg` is a placeholder for your image; replace it with your own file.

### 1. Generate a key

```bash
./gradlew -q run --args="key"
```

The output is 64 hex characters (32 bytes), for example:

```text
9f0c7a51d2e4b68304a1c5e7f8902d3b6c4e8a19f0b7d253c6a9e4815f0d27b3
```

### 2. Encrypt a photo

```bash
./gradlew -q run --args="enc photo.jpg noise.png --key 9f0c7a51d2e4b68304a1c5e7f8902d3b6c4e8a19f0b7d253c6a9e4815f0d27b3"
```

### 3. Decrypt

```bash
./gradlew -q run --args="dec noise.png denoise.png --key 9f0c7a51d2e4b68304a1c5e7f8902d3b6c4e8a19f0b7d253c6a9e4815f0d27b3"
```

The same with a password:

```bash
./gradlew -q run --args="enc photo.jpg noise.png --pass 'my reliable password'"
./gradlew -q run --args="dec noise.png denoise.png --pass 'my reliable password'"
```

If quoted arguments with spaces are not passed correctly, it is easier to use an installed build:

```bash
build/install/ChaChaPix/bin/ChaChaPix enc photo.jpg noise.png --pass 'my reliable password'
```

On success, the program prints the output name and the elapsed time in milliseconds (CLI messages are currently in Russian):

```text
зашифровано: noise.png (312 мс)
расшифровано: denoise.png (287 мс)
```

---

## CLI: all commands

Call format:

```text
key
enc|encrypt <source_image> <noise.png> --key <64 hex characters>
enc|encrypt <source_image> <noise.png> --pass <password>
dec|decrypt <noise.png> <restored.png> --key <64 hex characters>
dec|decrypt <noise.png> <restored.png> --pass <password>
enc-dir|encrypt-dir <folder> <folder> --key <64 hex characters> [--threads N] [--force]
dec-dir|decrypt-dir <folder> <folder> --pass <password> [--threads N] [--force]
```

| Command | Purpose |
| --- | --- |
| `key` | Prints a random 32-byte key in hex. |
| `enc`, `encrypt` | Reads an image and writes a PNG with noise. |
| `dec`, `decrypt` | Reads a noisy PNG, verifies the tag, and writes a PNG with the original pixels. |
| `enc-dir`, `encrypt-dir` | Encrypts all images in a folder in parallel. |
| `dec-dir`, `decrypt-dir` | Restores all noise PNGs in a folder in parallel. |

Flags:

- `--key <hex>` — a 32-byte key, exactly 64 hex characters.
- `--pass <password>` or `--password <password>` — the password for PBKDF2.
- If no flags are given, the third positional argument is treated as a hex key: `enc in.png out.png <hex>`.
- If both `--key` and `--pass` are given, `--key` takes priority.
- `--threads N` (`*-dir` only) — the number of parallel workers; default `min(CPU, 8)`.
- `--force` (`*-dir` only) — allow overwriting existing result files. Without the flag, such files are left untouched and counted as errors.
- The secret type must match the file: noise created with a password cannot be opened with `--key`, and vice versa.

Read, write, encryption, and authentication errors are printed to `stderr` and terminate the process with a non-zero code; an unknown command or too few arguments give exit code `2`. Single `enc` and `dec` commands write directly to the specified file and overwrite it; batch `enc-dir` and `dec-dir` overwrite results only with `--force`.

---

## Batch folder processing

For a dozen or more images, use `enc-dir` / `dec-dir`: one JVM process, a fixed thread pool, and a shared key without passing it in argv for every file.

```bash
./gradlew installDist
build/install/ChaChaPix/bin/ChaChaPix enc-dir photos noise --key <64 hex> --threads 6
build/install/ChaChaPix/bin/ChaChaPix dec-dir noise restored --key <64 hex> --threads 6
```

- `enc-dir` picks files with extensions `png/jpg/jpeg/bmp/gif/wbmp/tif/tiff`, `dec-dir` only `png`. Subfolders are not traversed.
- Names: `photo.jpg` → `noise/photo.jpg.png` → `restored/photo.jpg.restored.png`.
- The destination folder is created automatically.
- An error in one file does not stop the rest: it is printed to `stderr`, the exit code is `1`, and stdout contains a summary `зашифровано: N/M за X мс` ("encrypted: N/M in X ms"; CLI messages are in Russian).
- The same key can be used for all files: nonce and salt are generated fresh for each one.
- With `--pass`, PBKDF2 runs for every file (600,000 iterations by default), so a raw key is noticeably faster.
- Keep the number of threads no higher than the number of cores and mind memory: each worker holds several copies of an image at once.

### Safe result writing

- **Input and output folders must differ.** The comparison uses `Files.isSameFile`, so it catches `.`, `..`, and symlinks. If they match, the command exits with an error without creating or changing anything.
- **Without `--force`, existing results are not overwritten.** Such a file goes into the error list (`файл уже существует ... нужен флаг --force` — "file already exists ... the `--force` flag is required"), while the other files continue. The check runs before encryption so no work is wasted.
- **Temporary file and atomic rename.** The result is first written to a hidden `.<name>.<uuid>.tmp` file in the same folder, then renamed to the target name (`ATOMIC_MOVE`). A partially written file never appears under the real name, and on error the temporary file is deleted while the old result stays untouched.
- **Name collisions.** If two source files produce the same result name (case-insensitively: on Windows and macOS `A.png` and `a.png` are the same file), the second file is marked as an error rather than overwriting the first.

Notes:

- If the process is killed mid-run, `.*.tmp` files may remain in the destination folder. They can be safely deleted: they do not affect real results.
- Without `--force`, there is a tiny window between the existence check and the rename in which another process can create the same file. With `--force`, the rename is atomic. There is no forced `fsync` before the rename, so a sudden power loss may leave an empty file on some filesystems.
- The single `enc` and `dec` commands do not provide these guarantees yet.

From Python, the same pool can be called directly via JPype — see [Usage from Python](#usage-from-python).

---

## How it works

### Encryption pipeline

1. `ImageIO.read()` decodes the source into a `BufferedImage`.
2. `getRGB()` returns an `IntArray` in `ARGB` format. Each `Int` is stored **big-endian** as 4 bytes `A, R, G, B`; the data length is `Len = W * H * 4`.
3. The layout is computed: `rows = ceil((80 + Len) / (3 * W))`, noise capacity `capacity = 3 * W * rows`, body length `capacity - 80`.
4. The body is the pixels plus zero padding to fill a whole noise row. After encryption, the padding is indistinguishable from noise.
5. Generated:
   - a 24-byte `nonce` — always;
   - a 16-byte `salt` — only for a password (zeros for a raw key, but still included in AAD).
6. A 64-byte header is built: version, AEAD and KDF identifiers, PBKDF2 iteration count, sizes, nonce, salt.
7. `XChaCha20Poly1305.seal(key, nonce, body, header)` is called: ciphertext + Poly1305 tag, with the header used as **AAD**.
8. The container is assembled to exactly `capacity` bytes: `header || tag || ciphertext`. There is no unauthenticated tail.
9. The container is split into byte triples and turned into noise RGB pixels; alpha = `255`.
10. A PNG is written.

Decryption is the mirror operation: RGB bytes are restored from the pixels, magic and version are checked, then:

- version `2`: the header is parsed and validated (algorithms, iteration range, size consistency), the noise size must exactly match the expected one, the key is derived, Poly1305 is verified, and only then is the result written;
- version `1`: the container is parsed by the old code (see below), with the same result.

### Container format

All multi-byte numbers in the header are **big-endian**. Below is version `2`, the format created now.

```text
Offset:    0   4  5  6  7   8    12   16   20   24        48        64    80
           +---+--+--+--+--+----+----+----+----+---------+---------+-----+--------------------+
Field:     |MGC|V |A |K |R |iter| W  | H  |Len | nonce   | salt    | tag | ciphertext         |
           +---+--+--+--+--+----+----+----+----+---------+---------+-----+--------------------+
Size:       4  1  1  1  1   4    4    4    4     24        16        16   capacity - 80
```

| Offset | Size | Field | Description |
| ---: | ---: | --- | --- |
| `0..3` | 4 | `MGC` | Magic `0x43485058` = ASCII `CHPX`. |
| `4` | 1 | `V` | Format version, currently `2`. |
| `5` | 1 | `A` | AEAD algorithm: `1` = XChaCha20-Poly1305. |
| `6` | 1 | `K` | KDF: `0` = raw key, `1` = PBKDF2-HMAC-SHA256. |
| `7` | 1 | `R` | Reserved, must be `0`. |
| `8..11` | 4 | `iter` | PBKDF2 iteration count; `0` for a raw key. |
| `12..15` | 4 | `W` | Source image width. |
| `16..19` | 4 | `H` | Source image height. |
| `20..23` | 4 | `Len` | `W * H * 4`, the ARGB data length. |
| `24..47` | 24 | `nonce` | XChaCha20 nonce. |
| `48..63` | 16 | `salt` | PBKDF2 salt; zeros for a raw key. |
| `64..79` | 16 | `tag` | Poly1305 tag. |
| `80..` | `capacity - 80` | `ciphertext` | Encrypted ARGB bytes and zero padding to fill the noise row. |

The entire 64-byte header is passed to Poly1305 as AAD, so changing the version, algorithm identifiers, iteration count, sizes, nonce, or salt breaks the tag.

Header fields are checked **before** the key is derived: unknown algorithm identifiers, a non-zero reserved byte, inconsistent data length, and iteration counts outside `100,000 .. 10,000,000` are rejected immediately. This protects against CPU exhaustion via a forged iteration count. The noise size must match exactly what follows from the header: extra and missing rows are rejected.

Algorithm identifiers and KDF parameters in the header make it possible to change algorithms or raise the KDF cost later without breaking already created files.

#### Version 1 format (read-only)

The previous format is still decrypted, but new files are no longer created this way. The 58-byte header is `MGC`(4) `V=1`(1) `F`(1, secret type: `0` = raw key, `1` = password) `W`(4) `H`(4) `Len`(4) `nonce`(24) `salt`(16), followed by `tag`(16) and `ciphertext`(`Len`) at offset `74`. Passwords use the old 210,000 iterations, and the random padding at the end of the file **is not authenticated** — a flaw fixed in version 2.

### Packing into PNG

The noise has the same width as the source and the height:

```text
rows = ceil((80 + Len) / (3 * W))
```

Mapping container bytes to pixels:

```text
container[3*i]     -> pixel i R
container[3*i + 1] -> pixel i G
container[3*i + 2] -> pixel i B
A                  -> 255
```

Example: 640×640 → `Len = 1,638,400`, useful part `80 + Len = 1,638,480`, 1,920 bytes per row → `854` noise rows. The capacity is `1,639,680` bytes, so padding takes 1,200 bytes: it is part of the authenticated body and looks like noise.

When reading noise, only RGB is used; the alpha channel is ignored.

### Cryptographic scheme

```
subkey   = HChaCha20(key, nonce[0..15])            // our own code
subnonce = 0x00000000 || nonce[16..23]             // 12 bytes

(ciphertext, tag) = ChaCha20-Poly1305(subkey, subnonce, plaintext, AAD)   // JDK, RFC 8439
```

Inside the JDK implementation, the one-time Poly1305 key comes from the ChaCha20 block with counter `0`, data is encrypted with counter `1`, and the tag is computed over `AAD || ciphertext || len(AAD) || len(ciphertext)`.

- `ChaCha.kt` — only `hChaCha20()`: 20 rounds (10 double-rounds of 8 quarter-rounds) over little-endian words; words `0..3` and `12..15` are output. This is the only cryptographic primitive missing from the JDK.
- `XChaCha20.kt` — derives subkey/subnonce and encrypts via `Cipher.getInstance("ChaCha20")`.
- `XChaCha20Poly1305.kt` — the same for AEAD via `Cipher.getInstance("ChaCha20-Poly1305")`. The subkey is zeroed after use.
- Tag comparison on decryption is performed by the JDK; a mismatch is turned into an `IllegalArgumentException`.

The actual encryption and MAC are done by the JDK's verified implementation (RFC 8439), and only HChaCha20 is custom code. It is checked against public test vectors from the XChaCha20-Poly1305 draft (see [Tests](#tests)). The algorithms did not change when moving to version 2, so version 1 files created with the earlier custom ChaCha20 and Poly1305 still decrypt unchanged.

---

## Keys and passwords

### Raw key

- Exactly **32 bytes / 256 bits**, passed as hex without the `0x` prefix.
- The `key` command uses `SecureRandom`.
- The key is not stored in the noise. Losing the key means losing the data.

### Password

- PBKDF2-HMAC-SHA256, **600,000 iterations** by default, 256-bit output. The iteration count is written into the header, so decryption takes it from there; the allowed range is `100,000 .. 10,000,000`.
- Version 1 files use the old value — 210,000 iterations.
- The **16-byte** salt is random for each encryption and stored in the header.
- `PBEKeySpec` is cleared after use, and the derived key is zeroed immediately after the work is done.
- The salt prevents reusing the same table for different files, but adds no entropy to a weak password.
- The iteration count for encryption can be set from code: `NoiseImage.encrypt(source, target, spec, pbkdf2Iterations = 1_000_000)`.

> Handle secrets carefully: command-line arguments are visible in shell history and in the process list. For real use, consider a secure way of supplying the secret or call the library directly from your code.

---

## Integrity checks: what is actually verified

In version 2, Poly1305 covers:

- the entire 64-byte header (via AAD);
- the 16-byte tag — compared with the computed one;
- the whole body: ARGB data **and padding**.

Therefore, decryption fails if any RGB byte of the file is changed: magic, version, algorithm identifiers, iteration count, sizes, nonce, salt, tag, ciphertext, or padding. A wrong key or password also produces an authentication error. Added or missing noise rows are rejected by the size check.

Important nuances:

- **Noise alpha is not used.** Changing only the alpha channel does not affect the result.
- **Version 1 is weaker.** The random padding at the end of such files is not authenticated: changes to the tail go unnoticed. This is not the case for new files.
- The result is written only after the tag is successfully verified: on error, a corrupted `restored.png` is not created.

---

## Limitations and security

- This is **not steganography**: the noise file obviously looks like an encrypted container. The content is hidden, not the fact of encryption.
- Only pixels are preserved. File names, EXIF, ICC profiles, layers, and other metadata are lost.
- A source JPEG is already decoded; what is restored is the decoded ARGB pixels, not the original JPEG bytes.
- Everything is held in memory: you need a `4*W*H`-byte array for the plaintext, the noise container `3*W*rows`, an `IntArray` of pixels, and intermediate copies. Very large images are limited by `Int.MAX_VALUE`.
- The output is always PNG. Writing to a `.jpg` still produces PNG data with that extension — prefer `.png`.
- The nonce is chosen randomly (192 bits) for each encryption, so nonce reuse in normal use is practically impossible. When using the library directly, never use the same nonce with the same key twice.
- With batch processing, memory is multiplied by the number of threads: each worker holds several copies of the current image. Reduce `--threads` for very large photos.
- AEAD is performed by the JDK's `ChaCha20-Poly1305`, and only HChaCha20 is custom code. This small part and the container format have not undergone an external cryptographic audit. For critical systems, consider more mature solutions (libsodium, Bouncy Castle, Tink, etc.).
- `ChaCha20-Poly1305` is available in the JDK since version 11; the project targets JDK 21.
- Version 2 files cannot be opened by older builds of the program; the new build reads both formats.
- Any re-encoding of the noise (JPEG, recompression by a messenger, screenshot) changes the RGB bytes and makes decryption impossible: this now applies to the padding as well.

---

## Tests

```bash
./gradlew test
```

The report is at `build/reports/tests/test/index.html`.

`CryptoVectorsTest` checks the cryptographic layer:

- HChaCha20 from the XChaCha20 draft test vector;
- the XChaCha20 keystream with counters `0` and `1`;
- the full XChaCha20-Poly1305 AEAD draft vector with AAD;
- the JDK's `ChaCha20-Poly1305` on the RFC 8439 vector (section 2.8.2);
- round-trips at sizes around block boundaries (0, 1, 15, 16, 17, 63, 64, 65, 1000, 65537 bytes);
- detection of substituted ciphertext, tag, AAD, nonce, and key;
- reuse of a (key, nonce) pair across separate calls.

`NoiseImageTest` checks application scenarios:

- a full cycle with a key preserves every ARGB pixel;
- a full cycle with a password;
- a changed noise pixel is rejected;
- a wrong key is rejected;
- a 1×1 image encrypts and decrypts correctly.

`FormatV2Test` checks version 2 and compatibility:

- the header is encoded and parsed without losses;
- unknown versions, algorithm and KDF identifiers, a non-zero reserved byte, out-of-range iteration counts, and inconsistent lengths are rejected;
- changed padding and an extra noise row are rejected;
- a non-default PBKDF2 iteration count is written to the header and used on decryption;
- version 1 files (with a key and with a password) still decrypt.

`BatchTest` checks a parallel round-trip of six images and that one corrupted file does not stop the others.

`SafeBatchTest` checks safe writing:

- matching input and output folders (including paths via `.`) are rejected and nothing changes;
- without `--force`, existing results are untouched; with the flag, they are overwritten;
- no temporary files remain after success or error, and the old result survives an error;
- the temporary file is created in the destination folder.

---

## Project structure

```text
src/main/kotlin/zov/cha2pic/
├── Main.kt                  CLI: key / enc / dec / *-dir, argument parsing, --force
├── Batch.kt                 folder processing with parallel threads
├── SafeOutput.kt            writing via a temporary file and atomic rename
├── NoiseImage.kt            images, v2 container layout, encryption/decryption
├── ContainerHeader.kt       v2 header: encoding, parsing, validation
├── Kdf.kt                   key derivation (raw / PBKDF2) and zeroing the derived key
├── LegacyV1.kt              reading version 1 files
├── XChaCha20Poly1305.kt     AEAD: seal/open, AAD, on top of the JDK ChaCha20-Poly1305
├── XChaCha20.kt             XChaCha20: subkey via HChaCha20 + Cipher("ChaCha20")
├── ChaCha.kt                HChaCha20 (the only custom primitive)
└── CryptoUtil.kt            little/big-endian, hex

src/test/kotlin/zov/cha2pic/
├── CryptoVectorsTest.kt     reference cryptographic vectors
├── NoiseImageTest.kt        round-trip, changed pixel, wrong key, 1×1
├── FormatV2Test.kt          v2 header, padding, KDF iterations, v1 reading
├── BatchTest.kt             parallel round-trip and failed-file reporting
└── SafeBatchTest.kt         overwriting, temporary files, matching folders
```

Root files:

- `build.gradle.kts`, `settings.gradle.kts`, `gradle.properties` — Gradle/Kotlin/JDK 21 configuration.
- `gradlew`, `gradlew.bat`, `gradle/wrapper/` — Gradle Wrapper 9.8.0.
- `LICENSE` — Apache License 2.0.

No sample images are included in the repository: create your own using the commands in [Quick start](#quick-start).

---

## Using as a library

The key entry points are `Batch`, `NoiseImage`, `XChaCha20Poly1305`, `XChaCha20`. Internal classes are marked `internal`.

```kotlin
import java.io.File
import java.security.SecureRandom
import zov.cha2pic.Batch
import zov.cha2pic.KeySpec
import zov.cha2pic.NoiseImage

val key = ByteArray(32).also { SecureRandom().nextBytes(it) }

NoiseImage.encrypt(File("photo.jpg"), File("noise.png"), KeySpec.Raw(key))
NoiseImage.decrypt(File("noise.png"), File("restored.png"), KeySpec.Raw(key))

// Or with a password:
val password = "my password".toCharArray()
NoiseImage.encrypt(File("photo.jpg"), File("noise.png"), KeySpec.Password(password))
NoiseImage.decrypt(File("noise.png"), File("restored.png"), KeySpec.Password(password))
password.fill('\u0000')
```

A whole folder, in parallel:

```kotlin
val spec = KeySpec.Raw(key)
val encrypted = Batch.encrypt(File("photos"), File("noise"), spec, threads = 6)
val decrypted = Batch.decrypt(File("noise"), File("restored"), spec, threads = 6)
println("${encrypted.succeeded}/${encrypted.total} in ${encrypted.elapsedMs} ms")
// encrypted.failures: list of (file, error) for failed files

// Overwrite already existing results:
Batch.encrypt(File("photos"), File("noise"), spec, threads = 6, overwrite = true)
```

By default `overwrite = false`: existing result files are left untouched and go into `failures`. If the input and output folders are the same, an `IllegalArgumentException` is thrown.

Low-level AEAD:

```kotlin
import zov.cha2pic.XChaCha20Poly1305

val sealed = XChaCha20Poly1305.seal(key, nonce24, plaintext, aad)
val opened = XChaCha20Poly1305.open(key, nonce24, sealed.ciphertext, sealed.tag, aad)
```

`open()` throws `IllegalArgumentException` if the tag does not match. Never reuse the same `nonce24` with the same key.

Calling the same APIs from Python is described in [Usage from Python](#usage-from-python).

---

## Usage from Python

There is no ready-made Python package: the project is written in Kotlin/JVM. There are two working options.

### Via CLI (`subprocess`)

```python
import glob, subprocess

CLI = "build/install/ChaChaPix/bin/ChaChaPix"
key = "..."  # 64 hex characters

for src in glob.glob("photos/*.jpg"):
    dst = "noise/" + src.rsplit("/", 1)[-1] + ".png"
    subprocess.run([CLI, "enc", src, dst, key], check=True)
```

Pros: no extra packages needed. Cons: the JVM starts anew for every file (~50 ms) and the key is visible in the process list.

### Via JPype (recommended)

You need `pip install JPype1`, JDK 21, and a built JAR (`./gradlew jar`). The key stays inside the Python process:

```python
import jpype

jpype.startJVM(classpath=["build/libs/ChaChaPix-1.0-SNAPSHOT.jar"])
from java.io import File

# Kotlin objects are accessible via INSTANCE, nested classes via '$'
NoiseImage = jpype.JClass("zov.cha2pic.NoiseImage").INSTANCE
Batch = jpype.JClass("zov.cha2pic.Batch").INSTANCE
Raw = jpype.JClass("zov.cha2pic.KeySpec$Raw")
key = bytes.fromhex("...")  # exactly 32 bytes

# One file
NoiseImage.encrypt(File("photo.jpg"), File("noise.png"), Raw(key))
NoiseImage.decrypt(File("noise.png"), File("restored.png"), Raw(key))

# A whole folder, 6 parallel threads
result = Batch.encrypt(File("photos"), File("noise"), Raw(key), 6)
print(result.succeeded, "/", result.total, "in", result.elapsedMs, "ms")
for failure in result.failures:
    print("error:", failure.component1(), failure.component2())
```

`Batch.decrypt(File("noise"), File("restored"), Raw(key), 6)` is called the same way. A fifth argument can be passed as `True` to allow overwriting existing results: `Batch.encrypt(File("photos"), File("noise"), Raw(key), 6, True)`. A password can be passed via JPype as a `char[]`; for batch encryption it is simpler to use a raw key so you don't pay for PBKDF2 on every file.

---

## License

Apache 2.0 License
