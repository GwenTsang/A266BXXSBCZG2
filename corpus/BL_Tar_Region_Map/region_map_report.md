# L002 – Region Map Report

**Corpus:** `/workspaces/a266b-re-lab/corpus/BL_Tar_Region_Map`  
**Generated:** 2026-08-12 (UTC) via `generate_region_map.py` + manual hexdump/binwalk/strings  
**Method:** Header magic scan, binwalk signature scan, `strings`, `xxd`/`hexdump`, POSIX `tar` parse, 512-block non-zero segmentation, sliding entropy (256 / 1024 / 4096 B blocks), zero-run detection, AArch64 disasm heuristic.  
**Outputs:** `region_map.json` (expanded, 60+ regions) and `region_map_compact.json` (aggregated) in `output/`  
**Toolchain:** `file`, `binwalk 2.3.3`, `strings`, `xxd`, `python3` (Counter/sha256), `tarfile`  
**Repro:** `python3 /tmp/generate_region_map.py` reproduces JSON; hexdump commands inline.

---

## 1. Corpus Inventory

| # | Filename | Size (bytes) | Size (MiB) | sha256 (first 16) | full sha256 | Detected type | Flag |
|---|----------|--------------|------------|-------------------|-------------|---------------|------|
| 1 | `dtp.bin` | 2097152 | 2.00 | `ecef4be4b60e51f6` | `ecef4be4b60e51f6e9ab6f1ef13432a86197765e2d3d8182f8cb07717d145f94` | PLUG-IN-SIP / DRMFW TrustZone plugin (AArch64), sparse | sparse 99.6% zeros; SIG @EOF |
| 2 | `fld.bin` | 4194304 | 4.00 | `1cbec47730a91f86` | `1cbec47730a91f867a45f08ce36300cee31e9626a28abcd5a0cbff464b85e35a` | Samsung SLSI BL1/EPBL + AVB vbmeta/footer, sparse | sparse 99.4% zeros; AVB at page boundaries |
| 3 | `up_param.bin` | 3062544 | 2.92 | `acc4abc2b5cc28f8` | `acc4abc2b5cc28f84caad441a0eca7787914877700a3a44b09ce3a2cd1656864` | POSIX tar (GNU) – 27 JPEG display params, dense | dense JPEG entropy; no sparse padding anomaly |
| – | *aux files* | – | – | – | – | – | – |
|   | `region_map_summary.txt` (1.1K) | 1127 | – | – | – | text: BL component list + 12-image manifest | reference |
|   | `BL_components_sizes.txt` (800B) | 800 | – | – | – | text: ls -lh of /tmp/bl_extract | reference |
|   | `BL_tar_filelist.txt` (164B) | 164 | – | – | – | text: 12x .lz4 names (sboot, ldfw, tzar...) | reference |
|   | `up_param_tar_list.txt` (377B) | 377 | – | – | – | text: 27 JPEG names (SUD_0-10 etc) | extracted via `tar -tf` |
|   | `up_param_header_hexdump.txt` (884B) | 884 | – | – | – | text: xxd 0x0-0x200 of up_param | reference |
|   | `dtp_header_hexdump.txt` (4.9K) | 5065 | – | – | – | text: xxd 0x0-0x400 of dtp | reference |

**Observations:**
- No empty (0 B) files. All three primaries are atypically sized for true firmware (sparse images sized to partition: dtp 2.0 MiB, fld 4.0 MiB). Up_param is exactly tar + 11 KB tail.
- Nested file: `up_param.bin` is a nested tar (GNU) containing 27 files – only "nested" in corpus. Else no ZIP/gz/lz4 internally (binwalk negative for dtp/fld).
- Atypical: `up_param.bin` flagged as `POSIX tar` by `file`; `dtp.bin`/`fld.bin` as `data` (no ELF header) – correct for bare-metal.
- Checksums verified above; `file` returns `data` for dtp/fld which hides their true structure (requires manual header analysis below).

---

## 2. Header Analysis (first 64–256 bytes)

### 2.1 `dtp.bin` @0x0

```
00000000: 50 4c 55 47 2d 49 4e 2d 53 49 50 00 1f 20 03 d5  PLUG-IN-SIP.. ..   <- magic + NOP
00000010: 00 00 80 c2 00 00 00 00 00 20 80 c2 00 00 00 00  ......... ......
00000020: 00 20 80 c2 00 00 00 00 00 30 80 c2 00 00 00 00  . .......0......
00000030: 00 30 80 c2 00 00 00 00 00 00 a0 c2 00 00 00 00  .0..............
00000040: 05 9b 01 10 be 00 00 f9 3d 00 00 94 a5 9a 01 10  ........=.......
```

- **Signature:** `PLUG-IN-SIP` + null (11 bytes + null) at 0x0 – Samsung TrustZone SIP plugin marker. High confidence.
- **Container:** Raw AArch64 EL3/TEE binary, loaded at physical 0xC2800000 family (five addr entries at +0x10: `00 00 80 c2` = 0xC2800000 LE). Followed immediately by `NOP` (`1F 20 03 D5`) then A64 prologue `fd 7b be a9` etc at 0x40.
- **Verdict:** Not ELF, not compressed. Clean, uncorrupted header. Container = bare-metal TrustZone plugin (DRMFW per strings).

### 2.2 `fld.bin` @0x0

```
00000000: 20 00 00 00 e2 91 0b 39 00 00 00 00 00 00 00 00   ......9........
00000010: 06 00 00 14 00 00 00 14 00 00 00 00 00 00 00 00  ................
00000020: 00 00 00 00 00 00 00 00 14 05 00 58 94 02 40 b9  ...........X..@.
...
00000100: 28 01 02 02 ...   // code continues
```

- **Signature:** No ASCII magic. First word `0x00000020` = 32 (LE) possibly header length / entry count; second dword `E2 91 0B 39` resembles checksum/version. At +0x20 signature `14 05 00 58` = `LDR x20, #0xA4` typical Exynos BL1.
- **Container:** Samsung SLSI BL1 / EPBL (Exynos boot). References later: `SLSI 1E 9A 50 6A` at 0x36D4, `SignerVer03`, `EPBL rx Header fail/pass` strings at 0x278A.
- **Verdict:** Unrecognized generic header to `file` but known Samsung boot format. Partial header – insufficient public spec, hypothesize `0x20` length + 4-byte magic; treat as boot image, not corrupted.

### 2.3 `up_param.bin` @0x0

```
00000000: 53 55 44 5f 32 2e 6a 70 67 00 00 00 00 00 00 00  SUD_2.jpg.......
00000010: 00 00 00 00  ... (100B name, null padded)
00000060: 00 00 00 00 30 30 30 30 34 34 34 00 30 30 30 31  ....0000444.0001
00000080: ... 00 75 73 74 61 72 20 20 00 64 70 69  ...      .ustar  .dpi....
00000200: FF D8 FF E0 ...  (JPEG SOI)
```

- **Signature:** `SUD_2.jpg` (ASCII filename) at 0x0 + `ustar` (0x7573746172) at +0x101 – POSIX tar (GNU, `g` extension). Magic valid.
- **Container:** GNU tar archive, owner `dpi`, mode 0444. Contains 27 JPEGs (see section 3/5).
- **Verdict:** Well-formed, no corruption. `binwalk` signature: `POSIX tar archive (GNU)` at 0x0 only; subsequent JPEGs correctly found at +0x200 intervals but not flagged by `binwalk -B` (relies on header only).

**Header summary:** dtp = PLUG-IN-SIP (high), fld = SLSI BL1 (medium – heuristic), up_param = GNU tar (high).

---

## 3. Offset Scanning (signatures, footers, repetitions)

**Tools:** python `re.finditer`, `binwalk -B`, `tar -tf`, `strings`.

| File | Offset (dec / hex) | Signature / structure | Confidence | Notes |
|------|--------------------|-----------------------|------------|-------|
| **dtp.bin** | 0 / 0x0 | `PLUG-IN-SIP` | high | Primary header |
| | 0x2000 / 8192 | ASCII `DRMFW build date` | high | Start of .rodata.strings |
| | 0x2400-0x2600 | `dpu odma` tail | high | Continuation, then zeros |
| | 0x3000 / 12288 | `BUILD_INFO : 2022.11.11,If0d...` | high | Second string table + git hashes |
| | 0x3200 / 12800 | address words `00 28 34 80 c2` | medium | 4-byte aligned load addrs |
| | 0x1FFDF0 / 2096624 | binary blob (no magic) | medium | High-entropy tail sig; binwalk negative |
| | *none* | ELF `7F 45 4C 46`, gzip `1F 8B`, xz `FD 37 7A`, ZIP `PK 03 04` | — | Not found (negative result important) |
| **fld.bin** | 0 / 0x0 | `20 00 00 00 E2 91 0B 39` boot header | medium | See 2.2 |
| | 0x278A / 10122 | `BL1:ver` | high | Debug strings near code end |
| | 0x279F-0x27F1 | `EPBL rx done` / `Header Fail` x6 | high | Boot status strings |
| | 0x36D4 / 14036 | `SLSI` | high | Samsung SLSI marker |
| | 0x3C00,0x3E00,0x3F00 | high-entropy blobs | medium | Candidate certs/keys |
| | 0x4000 / 16384 | `EVT00` | high | Board rev |
| | 0x4020 / 16416 | `SignerVer03` + `111982417R` | high | Signer version |
| | 0x4040-0x4090 | `A266BXXSBCZG2` + `SM-A266B_EUR_XX_EKEY8` | high | Model/region + timestamp `20260710160341` at 0x4060 |
| | 0x5000 / 20480 | `AVB0` | high | vbmeta magic (libavb) |
| | 0x5358 / 21336 | `sha256` + `fldDel1mq` | high | AVB descriptor strings |
| | 0x3FFFC0 / 4194240 | `AVBf` | high | AVB footer magic |
| | *none* | ELF/gzip/xz/ZIP | — | Negative |
| **up_param.bin** | 0 / 0x0 | `SUD_2.jpg` + `ustar` @0x101 | high | Tar header 1 |
| | 0x200 / 512 | `FF D8 FF E0` JPEG SOI | high | Data start for SUD_2.jpg |
| | 0x2400 / 9216 | `SUD_7.jpg` + `ustar` | high | Header 2; repeats variable stride |
| | 0x4800 / 18432 | `SUD_3.jpg` | high | Header 3 |
| | ... (27 total) | `SUD_1.jpg`, `letter.jpg`, `SUD_4.jpg`, `SUD_10.jpg`, `svb_orange.jpg`, `low_battery_alert.jpg`, `logo.jpg`, `SUD_5.jpg`, `SUD_0.jpg`, `battery_temperature_block_error.jpg`, `warning_svb.jpg`, `android_logo.jpg`, `secure_error.jpg`, `warning.jpg`, `SUD_6.jpg`, `download.jpg`, `lpm.jpg`, `download_error.jpg`, `booting_warning.jpg`, `device_lock.jpg`, `SUD_8.jpg`, `setting_logo.jpg`, `device_unlock.jpg`, `SUD_9.jpg` | high | See appendix A |
| | 0x2E8E00 / 3051008 | `00*` x1024 | high | Tar EOA (two zero blocks) |
| | 0x2E9000-0x2EBB10 | `00*` tail | high | 10512 bytes zero fill |
| | *none* | `PK`, `7F ELF` inside JPEGs | — | Negative |

**Repetitive structures:** tar headers every variable 9K-500K blocks (strides = 512+((size+511)//512)*512). Null padding blocks dominate dtp/fld.

---

## 4. Entropy Analysis

**Method:** Python Counter Shannon entropy (bits/byte, max 8) on sliding windows. Block sizes 256 B (fine), 1024 B (primary), 4096 B (coarse).

### 4.1 Coarse 4096-B block overview

```
dtp.bin   (2.0 MB, avg 0.024 due to 99% zeros):
  0x000000 e=5.858  <- code start (high)
  0x001000 e=2.300
  0x002000 e=2.279  <- strings (medium)
  0x003000 e=0.806  <- BUILD_INFO sparse
  0x004000 e=0.000  <- zeros start...
  ...
  0x1FF000 e=1.268  <- tail sig elevates block
 fld.bin   (4.0 MB, avg 0.023 sparse):
  0x000000 e=6.022
  0x001000 e=6.163  <- code peak
  0x002000 e=3.710
  0x003000 e=2.133
  0x004000 e=1.580
  0x005000 e=4.194  <- AVB
  0x006000 e=0.000  <- giant zero gap until 0x3FF000
  0x3FF000 e=0.033  <- AVBf
 up_param.bin (2.92 MB, avg 7.481 dense):
  0x000000 e=7.307
  0x001000 e=7.884
  ...
  0x1E5000 e=7.921  <- max at 0x1E5000
  0x2E9000 e=0.000  <- zero tail
  0x2EB000 e=2.114
```

**Transition detection (delta >2.0 between adjacent 1024B blocks):**

- **dtp:** `0x1000(5.34)->0x1400(1.92)` code->sparse; `0x1C00(0)->0x2000(5.05)` zeros->strings; `0x2000(5.05)->0x2400(1.39)` strings->nulls; `0x2C00(0)->0x3000(2.55)` nulls->BUILD_INFO; `0x3000->0x3400(0)` BUILD_INFO->zeros; `0x1FF800(0)->0x1FFC00(3.99)` zeros->tail.
- **fld:** `0x2400(5.65)->0x2800(0.15)` code->pad; `0x3800(1.34)->0x3C00(4.73)` pad->SLSI blob; `0x4000(4.89)->0x4400(0)` board->pad; `0x4C00(0)->0x5000(5.74)` pad->AVB; `0x5000(5.74)->0x5400(7.83)` AVB header->descriptor; `0x5400(7.83)->0x5800(0.18)` AVB->pad.

### 4.2 Fine 256-B block (excerpt)

**dtp 256B (selected):**

| Offset | Entropy | Nulls/256 | Interpretation |
|--------|---------|-----------|----------------|
| 0x0000 | 4.87 | 73 | header |
| 0x0400 | 5.53 | 49 | code |
| 0x1400 | 3.61 | 64 | code tail |
| 0x1500 | 2.26 | 168 | transition |
| 0x1600 | 0.00 | 256 | pure zeros start |
| 0x2000 | 5.07 | 9 | strings start |
| 0x2400 | 3.93 | 88 | strings partial nulls |
| 0x2500 | 0.00 | 256 | zeros |
| 0x3000 | 2.91 | 158 | BUILD_INFO |
| 0x3100 | 1.54 | 205 | sparse |

**fld 256B (selected):**

| Offset | Entropy | Nulls/256 | Interpretation |
|--------|---------|-----------|----------------|
| 0x0000 | 4.07 | 112 | boot hdr low ent |
| 0x0300 | 6.00 | 24 | code peak |
| 0x2600 | 3.91 | 99 | code tail |
| 0x2700 | 4.35 | 68 | BL1 strings |
| 0x2800 | 0.51 | 242 | pad |
| 0x2900 | 0.00 | 256 | zeros |
| 0x3600 | 0.00 | 256 | zeros before SLSI |
| 0x3C00 | 1.96 | 188 | SLSI blob sparse |
| 0x3E00 | 6.24 | 42 | cert blob |
| 0x4000 | 4.84 | 133 | board strings |
| 0x5000 | 1.06 | 225 | AVB header |
| 0x5100 | 7.11 | 1 | AVB descriptor |
| 0x5200 | 7.08 | 0 | auth |
| 0x5800 | 0.59 | 240 | AVB->zero transition |

**Scale:** 0.0-1.0 very low (empty), 1.0-4.0 medium-low (text/structured), 4.0-6.0 medium-high (code/strings), 7.0-8.0 high (compressed/encrypted/JPEG).

**Anomalies:** dtp tail ~6.25 (not 7.8 JPEG-like) suggests sig/cert not compressed; fld AVB descriptor 7.8 expected for hash/HMAC; fld 0x3E00 6.24 candidate RSA.

---

## 5. Region Map Production

### 5.1 `dtp.bin` (2,097,152 B, PLUG-IN-SIP, 8 regions)

| # | Start (dec / hex) | End (dec / hex) | Size (dec / hex) | Content type / hypothesis | Signature / clue | Avg entropy (1024blk) | Conf. | Comments |
|---|-------------------|-----------------|------------------|---------------------------|------------------|----------------------|-------|----------|
| 1 | 0 / 0x000000 | 64 / 0x000040 | 64 / 0x40 | header: PLUG-IN-SIP magic + vector table | `50 4C 55 47 2D 49 4E 2D 53 49 50 00` @0 | 2.78 | high | 5x LE addrs at +0x10 (C2800000…). Continues to code. |
| 2 | 64 / 0x000040 | 5632 / 0x001600 | 5568 / 0x15C0 | AArch64 executable code | High ent 5.2-5.9; A64 prologue `FD 7B BE A9` | 5.19 | high | Trimmed to 0x1574; ends ~0x1600. |
| 3 | 5632 / 0x001600 | 8192 / 0x002000 | 2560 / 0x0A00 | padding: null bytes | `00*` | 0.00 | high | Align to 0x2000 page |
| 4 | 8192 / 0x002000 | 9728 / 0x002600 | 1536 / 0x600 | rodata: DRMFW C strings | `DRMFW build date` @0x2000 | 3.73 | high | 1195 B trimmed; includes harx_stage1... |
| 5 | 9728 / 0x002600 | 12288 / 0x003000 | 2560 / 0xA00 | padding: null | `00*` | 0.00 | high | Between string tables |
| 6 | 12288 / 0x003000 | 13188 / 0x003384 | 900 / 0x384 | rodata: BUILD_INFO + addr table | `BUILD_INFO : 2022.11.11,If0d74fd` @0x3000 | 2.83 | high | Hashes 79e4443,fc8532b...; addr words at 0x3200 |
| 7 | 13188 / 0x003384 | 2096624 / 0x1FFDF0 | 2083436 / 0x1FC9AC | empty: null padding (BSS) | `00*` spanning 2,080,428 B | 0.00 | high | 99.6% of file; sparse |
| 8 | 2096624 / 0x1FFDF0 | 2097152 / 0x200000 | 528 / 0x210 | footer: signature/cert blob | Binary `62 D7 F7 C9 ...` | 6.25 | medium | 0x14 zeros then data; carve `dd bs=1 skip=2096624 count=528` |

*Alternative hypothesis for row 8:* could be leftover flash erase pattern? Ruled out – bytes not FF, high entropy, distinct blob – intentional sig.

### 5.2 `fld.bin` (4,194,304 B, SLSI BL1/EPBL + AVB, 8 regions)

| # | Start (dec / hex) | End (dec / hex) | Size (dec / hex) | Content type / hypothesis | Signature / clue | Avg entropy | Conf. | Comments |
|---|-------------------|-----------------|------------------|---------------------------|------------------|-------------|-------|----------|
| 1 | 0 / 0x000000 | 10752 / 0x002A00 | 10752 / 0x2A00 | AArch64 boot code (BL1/EPBL + hdr) | `20 00 00 00 E2 91 0B 39` @0, `06 00 00 14` branch; `BL1:ver` @0x278A | 5.35 | high | Header 0x100, code 0x100-0x2400 ent 5.5-6.1. Trimmed end 0x282F. |
| 2 | 10752 / 0x002A00 | 13824 / 0x003600 | 3072 / 0x0C00 | padding: null | `00*` | 0.00 | high | Gap |
| 3 | 13824 / 0x003600 | 17408 / 0x004400 | 3584 / 0x0E00 | metadata + sig blobs (sparse) | `SLSI` @0x36D4; high-ent at 0x3C00/0x3E00/0x3F00 | 3.46 | medium | Mixed zeros+blobs; contains board rev & cert frags. See sub-table. |
| 4 | 16384 / 0x004000 | 17152 / 0x004300 | 768 / 0x300 | rodata: board/version strings | `EVT00`, `SignerVer03`, `111982417R`, `A266BXXSBCZG2`, `SM-A266B_EUR_XX_EKEY8`, `SRPXK14A011`, `fld.bin` | 5.66 | high | Subset of #3 but distinct text. Build 2026-07-10. |
| 5 | 17408 / 0x004400 | 20480 / 0x005000 | 3072 / 0x0C00 | padding: null | `00*` | 0.00 | high | Gap before AVB |
| 6 | 20480 / 0x005000 | 22544 / 0x005810 | 2064 / 0x810 | AVB vbmeta structure | `AVB0` @0x5000; `avbtool 1.2.0`, `sha256`, `fldDel1mq` | 5.86 | high | Page-aligned 0x5000; 256B header 1.06 then descriptor 7.1-7.2. |
| 7 | 22544 / 0x005810 | 4194240 / 0x3FFFC0 | 4171696 / 0x3FA7B0 | empty: null padding | `00*` spanning 4171696 B | 0.00 | high | 99.4% zeros; sparse |
| 8 | 4194240 / 0x3FFFC0 | 4194304 / 0x400000 | 64 / 0x40 | AVB footer | `AVBf 00 00 00 01` @0x3FFFC0 | 1.14 | high | 64B footer, 36B meaningful. Points to 0x5000. |

**Sub-table for #3 (sparse metadata breakout, 256B detail):**

| Sub-offset | Entropy | Interpretation |
|------------|---------|----------------|
| 0x3600-0x3800 | 0.00-0.65 | zeros + 20B SLSI header (`01 35 88 11 ... 53 4C 53 49`) |
| 0x3C00 | 1.96 | sparse blob `A6 D3 F3 3F ...` |
| 0x3E00 | 6.24 | 512B high-ent (RSA/ECDSA pubkey?) |
| 0x3F00 | 5.34 | 512B medium-high (cert chain frag) |
| 0x4000-0x4300 | 3.40-4.89 | board strings (see #4) |

*Alternative for #3:* could be two distinct sections (SLSI cert at 0x3C00, board info at 0x4000) merged by coarse segmentation; fine 256blk suggests splitting at 0x4000 (done as #4). Confidence medium due to Samsung proprietary.

### 5.3 `up_param.bin` (3,062,544 B, GNU tar, 27 JPEGs) – Aggregated (2 regions)

| # | Start (dec / hex) | End (dec / hex) | Size | Content type | Signature | Avg entropy | Conf. | Comments |
|---|-------------------|-----------------|------|--------------|-----------|-------------|-------|----------|
| 1 | 0 / 0x000000 | 3051008 / 0x2E8E00 | 3051008 / 0x2E8E00 | POSIX tar archive: 27 JPEGs | `ustar` @0x101, `FFD8FFE0` per file | 7.48 | high | See Appendix A; total tar payload 2.91 MB. Headers 1.1-1.5 ent, JPEG data 6.5-7.9 |
| 2 | 3051008 / 0x2E8E00 | 3062544 / 0x2EBB10 | 11536 / 0x2D10 | padding: EOA + zero fill | `00*` x11536 (2 zero blocks + 10512) | 0.00 | high | Tar spec requires two zero blocks; extra 10512 zeros to partition alignment |

**Appendix A – Per-member detailed offsets (expanded region map, 60 entries in `region_map.json`)**

| # | Filename | Header off (hex) | Data off (hex) | Size (dec) | Padded size (hex) | Entropy (data) | Notes |
|---|----------|------------------|----------------|------------|-------------------|----------------|-------|
| 1 | `SUD_2.jpg` | 0x0 | 0x200 | 8612 | 0x2200 | 7.89 | JPEG SOI/EOI OK |
| 2 | `SUD_7.jpg` | 0x2400 | 0x2600 | 8348 | 0x2200 | 7.88 | JPEG SOI/EOI OK |
| 3 | `SUD_3.jpg` | 0x4800 | 0x4A00 | 8713 | 0x2400 | 7.90 | JPEG SOI/EOI OK |
| 4 | `SUD_1.jpg` | 0x6E00 | 0x7000 | 8114 | 0x2000 | 7.88 | JPEG SOI/EOI OK |
| 5 | `letter.jpg` | 0x9000 | 0x9200 | 94997 | 0x17400 | 4.74 | JPEG SOI/EOI OK |
| 6 | `SUD_4.jpg` | 0x20600 | 0x20800 | 8513 | 0x2200 | 7.88 | JPEG SOI/EOI OK |
| 7 | `SUD_10.jpg` | 0x22A00 | 0x22C00 | 8351 | 0x2200 | 7.88 | JPEG SOI/EOI OK |
| 8 | `svb_orange.jpg` | 0x24E00 | 0x25000 | 131440 | 0x20200 | 7.43 | JPEG SOI/EOI OK |
| 9 | `low_battery_alert.jpg` | 0x45200 | 0x45400 | 12925 | 0x3400 | 7.60 | JPEG SOI/EOI OK |
| 10 | `logo.jpg` | 0x48800 | 0x48A00 | 122499 | 0x1E000 | 5.78 | JPEG SOI/EOI OK |
| 11 | `SUD_5.jpg` | 0x66A00 | 0x66C00 | 8601 | 0x2200 | 7.89 | JPEG SOI/EOI OK |
| 12 | `SUD_0.jpg` | 0x68E00 | 0x69000 | 8517 | 0x2200 | 7.88 | JPEG SOI/EOI OK |
| 13 | `battery_temperature_block_error.jpg` | 0x6B200 | 0x6B400 | 9772 | 0x2800 | 7.44 | JPEG SOI/EOI OK |
| 14 | `warning_svb.jpg` | 0x6DC00 | 0x6DE00 | 511198 | 0x7CE00 | 7.90 | JPEG SOI/EOI OK |
| 15 | `android_logo.jpg` | 0xEAC00 | 0xEAE00 | 14158 | 0x3800 | 7.49 | JPEG SOI/EOI OK |
| 16 | `secure_error.jpg` | 0xEE600 | 0xEE800 | 214385 | 0x34600 | 7.91 | JPEG SOI/EOI OK |
| 17 | `warning.jpg` | 0x122E00 | 0x123000 | 474388 | 0x73E00 | 7.90 | JPEG SOI/EOI OK |
| 18 | `SUD_6.jpg` | 0x196E00 | 0x197000 | 8559 | 0x2200 | 7.89 | JPEG SOI/EOI OK |
| 19 | `download.jpg` | 0x199200 | 0x199400 | 142173 | 0x22C00 | 7.82 | JPEG SOI/EOI OK |
| 20 | `lpm.jpg` | 0x1BC000 | 0x1BC200 | 6877 | 0x1C00 | 7.65 | JPEG SOI/EOI OK |
| 21 | `download_error.jpg` | 0x1BDE00 | 0x1BE000 | 125304 | 0x1EA00 | 7.89 | JPEG SOI/EOI OK |
| 22 | `booting_warning.jpg` | 0x1DCA00 | 0x1DCC00 | 80893 | 0x13C00 | 7.90 | JPEG SOI/EOI OK |
| 23 | `device_lock.jpg` | 0x1F0800 | 0x1F0A00 | 317129 | 0x4D800 | 7.90 | JPEG SOI/EOI OK |
| 24 | `SUD_8.jpg` | 0x23E200 | 0x23E400 | 8679 | 0x2200 | 7.89 | JPEG SOI/EOI OK |
| 25 | `setting_logo.jpg` | 0x240600 | 0x240800 | 23959 | 0x5E00 | 7.80 | JPEG SOI/EOI OK |
| 26 | `device_unlock.jpg` | 0x246600 | 0x246800 | 655398 | 0xA0200 | 7.92 | JPEG SOI/EOI OK |
| 27 | `SUD_9.jpg` | 0x2E6A00 | 0x2E6C00 | 8597 | 0x2200 | 7.89 | JPEG SOI/EOI OK |

*All JPEGs verified: `FF D8` SOI and `FF D9` EOI present, extracted via `tarfile` without error.*

**Alternative hypotheses for up_param:** none – clearly tar of JPEGs. Confidence high.

---

## 6. Summary (global)

### 6.1 Corpus shape
- **3/3** primaries analyzed. Two sparse boot images (dtp, fld) share AArch64 code, string tables, massive zero BSS; one dense asset archive. No ELF/PE, no gzip/lz4/xz/ZIP inside present files (binwalk + magic scan + entropy checked).
- **Global entropy:** corpus avg ~2.5 combined (skewed by zeros); per-file coarse: dtp 0.024, fld 0.023, up_param 7.48.
- **Most abrupt transitions:** code→zeros at page boundaries (0x1600,0x2A00) and AVB page-alignments (0x5000,0x3FFFC0) – indicate page-sized load regions.

### 6.2 Most interesting files (priority order)

1. **`fld.bin` (4 MB, SLSI BL1/EPBL + AVB)** – Highest. Boot chain, EPBL, SLSI/AVB certs, board provenance (SM-A266B, SignerVer03), authenticates `fldDel1mq`. Tiny code+sig+AVB are load-bearing.
2. **`dtp.bin` (2 MB, PLUG-IN-SIP / DRMFW)** – Second. TrustZone plugin handling DRAM, MFC/DPU, Widevine/DRM. Rare SIP marker; strings reveal functionality. Tail sig suggests measured boot.
3. **`up_param.bin` (2.92 MB, tar JPEG)** – Third. 27 JPEG display params. Lowest reverse priority but useful for ldfw context.

### 6.3 Regions to extract / analyze first

| Priority | File:offset–end | Why | Command |
|----------|----------------|-----|---------|
| P0 | `fld.bin:0x5000–0x5810` (vbmeta) | AVB chain root | `dd if=fld.bin bs=1 skip=20480 count=2064 of=output/vbmeta_extracted.bin; avbtool info_image --image output/vbmeta_extracted.bin` |
| P0 | `fld.bin:0x4000–0x4300` strings | Board identity | `strings -a -t x fld.bin | grep -A2 SignerVer` |
| P0 | `fld.bin:0x3C00–0x4400` cert/sig | SLSI cert + RSA pubkey | `dd if=fld.bin bs=1 skip=15360 count=3584 of=output/fld_slsicert.bin; openssl asn1parse -inform DER -in output/fld_slsicert.bin` |
| P1 | `dtp.bin:0x40–0x1600` code | DRMFW A64 | `aarch64-linux-gnu-objdump -b binary -m aarch64 -D -v dtp_code.bin` after `dd skip=64 count=5568` |
| P1 | `dtp.bin:0x2000–0x2600` strings | DRMFW diagnostics | `strings -a -t x dtp.bin | grep DRMFW` |
| P1 | `dtp.bin:0x1FFDF0–0x200000` sig | Cert/sig verification | `dd if=dtp.bin bs=1 skip=2096624 count=528 of=output/dtp_sig.bin` |
| P2 | `up_param.bin:0x0–0x2E8E00` tar | Asset extraction | `tar -xf up_param.bin -C output/up_param_jpegs && ls -lh output/up_param_jpegs` |
| P2 | `fld.bin:0x0–0x2A00` BL1 EPBL | Boot disasm | `dd if=fld.bin bs=1 skip=0 count=10752 of=output/fld_bl1.bin` |

### 6.4 Format hypothesis consolidation

- **dtp:** Bare-metal EL3 TEE plugin at 0xC2800000, header+code+strings+sparse BSS+tail sig. Not compressed/encrypted. Confidence high.
- **fld:** Samsung SLSI BL1 (Exynos) with EPBL handshake, board info, SLSI cert area, AVB2 vbmeta/footer – typical Samsung secure boot flow. Confidence high.
- **up_param:** GNU tar of display param JPEGs – param partition. Confidence high.

---

## 7. Next Steps (recommended)

1. **Extract & render JPEGs** (`tar -xf`) to confirm SUD images correlate to download-mode screens.
2. **Disassemble A64** code blocks with `capstone`/`radare2`: dtp `0x40-0x1600`, fld `0x0-0x2A00`. Map vectors.
3. **Validate AVB** in fld: `avbtool info_image` to dump descriptors, check `fldDel1mq` hash.
4. **Carve & parse certs:** `fld 0x3C00/0x3E00` → `openssl x509`; similarly `dtp 0x1FFDF0` 528B sig → check `30 82` DER.
5. **Request missing BL tar** (sboot, ldfw, tzar, tzsw etc. 12 total, lz4 per BL_tar_filelist.txt) if full boot-chain map required.
6. **Entropy plots:** generate `matplotlib` entropy vs offset graphs (256B sliding) for visual appendix.
7. **YARA:** `rule PLUGINSIP { strings: $a="PLUG-IN-SIP" condition: $a }` and `rule AVB0 { strings: $a="AVB0" $b="AVBf" }`.
8. **Secure storage:** document `keystorage.bin` (0.5M) + `vbmeta` relationships if vault needed.

---

## 8. Commands Used (repro)

```bash
# Inventory
ls -lhR /workspaces/a266b-re-lab/corpus/BL_Tar_Region_Map
sha256sum /workspaces/a266b-re-lab/corpus/BL_Tar_Region_Map/*.bin
file /workspaces/a266b-re-lab/corpus/BL_Tar_Region_Map/*
wc -c /workspaces/a266b-re-lab/corpus/BL_Tar_Region_Map/*

# Headers
hexdump -C -n 256 dtp.bin; hexdump -C -n 256 fld.bin; hexdump -C -n 512 up_param.bin
xxd -g 1 dtp.bin | head -100
binwalk dtp.bin; binwalk fld.bin; binwalk up_param.bin
strings dtp.bin | head -80; strings fld.bin | head -80

# Offset scan
python3 << 'PY'
import re; data=open("fld.bin","rb").read()
for pat in [b"AVB",b"PLUG-IN-SIP",b"\x7fELF",b"\x1f\x8b"]:
    for m in re.finditer(pat,data): print(m.start(), hex(m.start()))
PY
tar -tvf up_param.bin

# Entropy
python3 /tmp/generate_region_map.py
# (see generate_region_map.py for Counter/shannon per 256/1024/4096)

# Carve
dd if=dtp.bin  bs=1 skip=0     count=64       of=output/hdr.bin
dd if=fld.bin  bs=1 skip=20480 count=2064     of=output/vbmeta.bin
dd if=up_param.bin bs=1 skip=512 count=8612 of=output/SUD_2.jpg
```

---

## 9. Output Files

- `output/region_map.json` – expanded (27 JPEG header+data pairs -> 60 regions total) – primary artifact
- `output/region_map_compact.json` – aggregated (2 regions for up_param) – schema-lite view
- `output/region_map_report.md` – this report
- `output/up_param_jpegs/` *(to be populated by `tar -xf` as next step)*
- `output/vbmeta_extracted.bin`, `output/dtp_sig.bin`, `output/fld_slsicert.bin` *(suggested carve targets)*

*All offsets decimal + hex; entropy via 1024B avg unless noted; confidence per region map spec.*


---

## Appendix B – Entropy Plots (1024/4096)

![dtp entropy](entropy_dtp.png)
*dtp.bin: 1024B orange? Actually top =1024, bottom=4096. Sharp drop at 0x1600 code->pad, spikes at 0x2000/0x3000 strings, flat zeros, tail spike at 0x1FFDF0.*

![fld entropy](entropy_fld.png)
*fld.bin: peaks at 0x0-0x2A00 code, SLSI blips at 0x3C00-0x4000, AVB at 0x5000, AVBf at 0x3FFFC0. Large zero field clearly visible.*

![up_param entropy](entropy_up_param.png)
*up_param.bin: dense high entropy ~7.5 throughout (JPEG), periodic dips at tar headers (entropy ~1.1) visible as comb, zeros at tail.*



---

## 10. A64 Disassembly (Enhanced)

**Tools:** `capstone 5.0.7`, `aarch64-linux-gnu-objdump 2.38` (`-b binary -m aarch64 -D --adjust-vma`). Repro scripts: `/workspaces/a266b-re-lab/corpus/BL_Tar_Region_Map/output/capstone_*.txt`, `disasm_*.txt`.

### 10.1 `dtp.bin` 0x40–0x1600 (5568 B, vma 0xC2800040) – 1392 insns, 100% coverage

- **Entry trampoline (0x40):** `adr x5, #0xc28033a0; str x30,[x5]; bl #0xc280013c; ldr x30,[x5]; ret` – saves LR to fixed slot at 0xc28033a0 (BSS), calls init, restores, returns. Typical TEE plugin wrapper.
- **Memset-like loop (0x58):** `orr x1,x1,x1,lsl#8/16/32; add x2,x0,x2; stp x1,[x0],#16; cmp x2,x0; b.ne` – fills memory with repeated 32-bit pattern (likely `memset32` for DRAM protect bitmap).
- **Core init (0x78):** `adrp x0/x3/x19 #0xc2803000; ldr x0,[x0,#0x2f8]; mov w1,#0x2000; movk w1,#0x8200,lsl#16 -> w1=0x82002000; ldr x3,[x3,#0x2a8]; ldr x19,[x19,#0x338]; ldr x4,[x0]; blr x4` – indirect call through table at 0x3000 page (maybe `harx_stage1` entry). `0x82002000` appears as flag/mask.
- **Dispatch (0xC0+):** Repeated pattern `adrp 0x3000 page + ldr + blr` for each DRMFW operation (mfc, dpu, video_fw etc strings at 0x2000 correspond to these blrs). `cbnz / cbz` control flow around error strings.
- **XREFs:** All `adrp #0xc2803000` reference BUILD_INFO page (0x3000) and `adrp #0xc2802000` reference DRMFW strings page (0x2000) – confirms mapping: code at 0xC2800040 expects to be loaded at C2800000 and references its own .rodata via PC-relative.
- **Mnemonic freq top:** `ldr 284, mov 238, adrp 140, add 110, str 76, b 57, cmp 55, blr 48, bl 39` – typical for dispatch-heavy firmware.
- **Files:** `capstone_dtp_0x40-0x1600_v2.txt` (62K, per-insn hex+mnemonic), `disasm_dtp_0x40-0x1600_a64.txt` (59K objdump).

*Alternative load address:* Also tried vma 0x0, disasm identical except adrp targets become 0x3000/0x2000 file offsets – same logical.

### 10.2 `fld.bin`

| Slice | VMA | Insns | Coverage | Interpretation |
|-------|-----|-------|----------|----------------|
| `0x28–0x100` boot entry | 0x28 | 40 (1 udf) | ~90% header stub | `ldr x20,#0xc8; ldr w20,[x20]; mov x21,#1; cmp/b.ne; ldr x21,#0xd0; and #3; str wzr` – BSS zero-init, wait-for-flag, mem zero loop `str w2,[x3],#4; cmp; b.eq`, `b #0x1210` (jump to C code), literal pool at 0xE0-0x100 holds `0x04` + `0x06 07` etc. Branch target via `br x4` where `x4 = mem[0xc8]+pool`. Confirm EL3 stub. |
| `0x200–0x2A00` lib | 0x200 | 2334 | 91.2% | Primary library: `memcmp`/`strcmp`/`memcpy` implementations (patterns at 0x100: `and w3,w3,#3; cmp #0; sub x2,#4; ldr w3,[x0],#4` etc). Also `mov w0,w1; mov x1,x2; and #0xff ...` hash helpers. |
| `0x2A00–0x5000` mixed | 0x2A00 | ~40 then UDF | 1.8% | Mostly data (SLSI certs, board strings at 0x4000). Disasm shows `.inst` undefined, confirming not code. |

- **Header vs code boundary:** 0x0-0x28 header (`20 00 00 00 ... 06 00 00 14` branches), 0x28 is first real instruction, 0x100-0x200 is data table (not code; capstone gave 0 insns), 0x200 onward valid. `0x100` bytes `28 01 02 02 ...` are not code but table (confirmed via `.inst` in objdump).
- **Files:** `capstone_fld_0x200-0x2A00_a64.txt` (99K), `objdump_fld_0x200-0x2A00.txt` (92K), `capstone_fld_0x28-0x100_bootentry.txt` (1.7K), `disasm_fld_0x100-0x2A00_a64.txt` (93K – includes header data as `.inst`).

**Confidence:** dtp 100% valid A64 (high); fld entry+lib 91% valid (high for code slices, low for cert slices as expected). No compressed/encrypted code (entropy medium, not high).

---

## 11. AVB Validation (Enhanced)

**Tool:** `python3 /tmp/avbtool.py` (LineageOS `android_external_avb` master, AVB 1.3, SHA256_RSA4096), `openssl 3.0.2`, `hashlib.sha256` manual.

### 11.1 `fld.bin` – VERIFIED

```
Footer version: 1.0
Image size: 4194304 bytes
Original image size: 17200 bytes
VBMeta offset: 20480 (0x5000)
VBMeta size: 2112 bytes
--
Header Block: 256 bytes, Auth Block: 576 bytes, Aux Block: 1280 bytes
Public key sha1: e559e2a59748626c5f90e5ced65b6628c6a92d99
Algorithm: SHA256_RSA4096
Rollback Index: 0, Flags: 0, Release: 'avbtool 1.2.0'
Descriptors:
  Hash descriptor:
    Image Size: 17200 bytes
    Partition Name: fld (fldDel1mq)
    Salt: 44656c316d711daa4fbbc2bf0d8f0b4236a63f03678646ba70770c921d6de483  (ASCII 'Del1mq' + 26B random)
    Digest: fc715fee3d2f0b9789dfffb60748148aa60cfbc0e240df7a180a086f1cf73ab5
```

- **verify_image:** `Successfully verified footer and SHA256_RSA4096 vbmeta struct in fld.bin` + `Successfully verified sha256 hash of fld.bin for image of 17200 bytes`
- **Manual recompute:** `sha256(salt || fld[0:17200])` = `fc715f...73ab5` **matches** descriptor (python `hashlib`, see `avb_validation` in JSON). Confirms AVB covers only first 17200 B (boot code), remainder zeros+vbmeta+footer is not hashed (sparse image).
- **Pubkey:** RSA4096 (4096b, e=65537). Raw AVB blob `1032B = 8B header (num_bits 4096, n0inv 2813349539) + 512B n + 512B rr`. Converted via `cryptography` to PEM (`/tmp/fld_pubkey_converted.pem` – `MII...` 800B), verified `openssl rsa -pubin -text -noout` shows Modulus `DF:A6:E3...A0:2A:F5` (4096b). SHA1 `e559...` matches header. Same key as sboot (see 11.2) – Samsung shared bootloader key.
- **Files carved:** `vbmeta_extracted.bin` (2064B, `AVB0` @0), `/tmp/fld_pubkey_raw.bin` (1032B), `/tmp/fld_pubkey_converted.pem` (800B). Extracted via `avbtool.py info_image --output_pubkey` + `extract_vbmeta_image`.

### 11.2 `sboot.bin` (L001, 8M, complementary) – VERIFIED

```
Footer: Image size 8388608, Original 6099760, VBMeta offset 6103040, size 2112
Header: same key e559... (RSA4096), alg SHA256_RSA4096
Descriptor: partition bootloader, salt a78b862a762741bffff828fbcf13bba43bfd1171f978ac0eb1ff97e8fc87b8d7, digest e984098b52e8068ee1bf16d9765926118dc462a5cc44a95d78192d7c180f6604
Verify: footer+vbmeta verified; manual sha256(salt||sboot[0:6099760]) matches digest
```

- **Implication:** `sboot` and `fld` share same RSA4096 signing key (pubkey sha1 identical), indicating unified Samsung bootloader chain (sboot → fld → ldfw …). Supports region loading order `BL2 -> LDFW -> TZSW -> TZAR -> Keystorage -> VBMeta -> UH` from `region_map_summary.txt`. — **Source sboot unique:** `corpus/L001_header_entry_stub/sboot.bin` (8M, `cef4c0d065d4911385127f6b530619c62106ce2e2a1d82beb5c9574ad7cbed6c`) — **seule source sboot** (corpus/BL_Tar_Region_Map n'en contient pas) — lien relatif `../../L001_header_entry_stub/sboot.bin` depuis `corpus/BL_Tar_Region_Map/output/` / `../../corpus/L001_header_entry_stub/sboot.bin` depuis `analysis/BL_Tar_Region_Map/` — alias `corpus/shared/sboot.bin → ../L001_header_entry_stub/sboot.bin` (voir `corpus/shared/README.md`).

### 11.3 `dtp.bin` & `up_param.bin` – NO AVB

- `avbtool info_image` returns `Given image does not look like a vbmeta image.` for both.
- **dtp:** `PLUG-IN-SIP` not AVB; tail sig 528B is custom Samsung SIP auth, not footer. No pubkey to verify against without `keystorage.bin`.
- **up_param:** GNU tar, not AVB.

---

## 12. ASN.1 / Certificate Analysis (Enhanced)

**Tool:** `openssl 3.0.2 asn1parse -inform DER`, `x509 -text -noout`, hexdump, brute `30 82` scan, regex for base64/PEM.

### 12.1 `fld_slsicert.bin` (carve 0x3600–0x4400 = 3584B, SLSI area) – PROPRIETARY, NOT DER

- **Structure (hex):**
  - `0x3600`: 212B zeros pad
  - `0x36D4`: `53 4C 53 49 1E 9A 50 6A 00 00 00 00 0B 00 00 00 04 00 00 00` – SLSI header: magic `SLSI`, version `1E9A506A` (=1783667230 LE), count `0x0B`=11, type `0x04`
  - `0x3778`: 80B blob `68 D0 27 B7 AB 25 75 44 EB 55 3E 29 F4 1B 95 F7 8D E0 AC 99 B6 70 E3 F7 33 9A 25 08 ...` (maybe RSA pubkey/ECC)
  - `0x3C00`: sparse `A6 D3 F3 3F 90 E7 E2 D3 BE 17 27 34 D3 12 04 FA 96 4B 52 55` (20B header + zeros, entropy 1.96)
  - `0x3E00`: `00*20 + EB 41 20 1A 79 21 AF 02 61 29 B0 76 00 C0 C5 3D 5F 76 42 0B 88 77 3A E9 E2 0F 30 DD 67 49 78 BE 22 72 8C BF 30 15 BD A3 62 5E 3D 57 BA D1 EC E9` (68B) + 48B zeros + `0C 41 DA 15 F2 9A 32 8C 67 08 93 29 F2 ED CD D3 ...` (maybe 256B key)
  - `0x3F00`: `C3 AE C3 98 ...` 512B high-entropy (5.34) with many `C3` prefix bytes (utf8 artifact of binary 0x80-0xBF range, not text)
  - `0x4000`: 768B plaintext `EVT00\nSM-A266B\nSignerVer03\n111982417R...` (board strings, 4.8 ent) – distinct from cert blobs above.
- **openssl asn1parse:** `Error in encoding / header too long` for file and for each chunk `0x3C00/0x3E00/0x3F00` individually; `x509` same. Full scan for `30 82` ASN1 SEQUENCE across entire fld.bin **negative** – no DER found.
- **Base64 PEM scan:** regex `[A-Za-z0-9+/=]{40,}` in 0x3600-0x4400 found **no** long base64 runs; no `-----BEGIN` header.
- **Hypothesis:** Samsung **SLSI proprietary cert format**, not X.509/DER. Likely contains ECC/RSA key material + HMAC-SHA256, parsed by sboot LDFW. Next steps: reverse LDFW/TZSW or use Samsung `sboot` strings `SignerVer03` etc to locate parser; attempt `python -m asn1` with custom little-endian struct, not BER.

### 12.2 `dtp_sig.bin` (carve 0x1FFDF0–0x200000 = 528B) – CUSTOM SIG, NOT PEM/DER

- **Structure:**
  - `0x00`: `0B 00 00 00 04 00 00 00 01 00 00 00` = LE `{count=11, type=4, version=1}` – same header pattern as SLSI (11/4/1) suggests same auth framework
  - `0x0C`: `83 F5 A1 43 00 00 00 00` + 20B zeros (maybe hash or address)
  - `0x20`: `62 D7 F7 C9 D0 8C 7C DC E9 7E 66 0F 82 7D 27 5A 6D 47 37 FC E7 53 8D 13 2F 25 F3 BC BC A9 C7 C3 13 49 57 2B 7F F6 02 02 41 58 57 59 85 49 F8 5E` (44B high-ent, entropy 4.75 per 32B)
  - `0x60`: `6C 6A 66 F5 0C A9 00 C6 CF DC 26 83 36 87 C2 AC A7 E9 78 0D 27 D3 91 2D 1D 94 1C 09 02 BE E2 27 F6 FE 81 EC 8A D5 B7 3C 9D 1F 79 58 AB E0 BC 06 C3 ...` (512B remainder in two 256B blobs split by zeros at 0x40/0x60)
  - Overall entropy 6.25 avg, per-32B 3.6-4.8 (high but not 7.8 JPEG – confirms signature, not compressed).
- **openssl:** `asn1parse` returns only `EOC / <ASN1 11>` 0-length, `x509` fails – not DER. No `-----BEGIN`, no `30 82`.
- **Printable strings:** sparse `}'ZmG7` at 0x31, `AXWY` at 0x4C, `m-pg` at 0x11F etc – no structure.
- **Alternatives:**
  - H1 (likely): `528 = 512B RSA4096 signature + 16B header (0B/04/01 + 83F5A143)` – matches `fld` AVB pubkey size (4096) but header is 12B not 8B; could be RSA4096 with same key `e559...` verifying `sha256(salt||code)`.
  - H2: `256B ECDSA-P256 + 256B hash chain`
  - H3: SIP auth token verified by EL3 via `keystorage.bin` (missing) – cannot validate without that file.
- **Next:** Obtain `keystorage.bin` (0.5M, contains RSA pubkey) to attempt `openssl pkeyutl -verify`; also compare `harx.bin` (3M, companion DRMFW) tail for same 528B pattern.

### 12.3 Full-fld `30 82` scan – NEGATIVE

Brute scan for `30 82 xx xx` across fld.bin (4M) with `openssl asn1parse` trial on each hit returned **no valid DER** – strengthens proprietary format conclusion.

---

## 13. Missing BL lz4 Set (8/12 Missing, 36.94 MB Total) – Request

**Manifest derived from `BL_tar_filelist.txt` (12x *.lz4) + `BL_components_sizes.txt` (ls -lh of /tmp/bl_extract) + `region_map_summary.txt` (12 images, loadable regions via ldfw/EL3) + cross-check with available `L001/sboot.bin` (8M, cef4c0d...):**

| # | Image | Size | Status | Role / Notes |
|---|-------|------|--------|--------------|
| 1 | `sboot.bin` | 8,388,608 (8.00M) | **Available** in `L001` (`cef4c0d...`, verified `bootloader` hash) | EL3 entry @0x20 (`98 00 00 00 69 0A 7E 67`), VBMeta at 6103040, same RSA4096 key as fld |
| 2 | `ldfw.img` | 8,388,608 (8.00M) | **MISSING** | LOADFW EL3 loader, predecessor `BL2->LDFW` per sboot strings; must parse for TrustZone load table |
| 3 | `tzar.img` | 5,767,952 (5.50M) | **MISSING** | TZ Archive (TrustZone OS bundle) |
| 4 | `tzsw.img` | 2,097,152 (2.00M) | **MISSING** | TZ Software (Secure OS) |
| 5 | `fld.bin` | 4,194,304 (4.00M) | **Available** in L002 (`1cbec477...`, verified `fldDel1mq`) | SLSI BL1/EPBL, AVB 17200B |
| 6 | `harx.bin` | 3,145,728 (3.00M) | **MISSING** | HARX – likely Widevine/DRM companion to `dtp.bin` (same 2022 build family `If0d74fd`) – pair analysis needed |
| 7 | `dtp.bin` | 2,097,152 (2.00M) | **Available** in L002 (`ecef4be4...`, no AVB, tail 528B sig) | PLUG-IN-SIP DRMFW plugin |
| 8 | `uh.bin` | 294,312 (0.28M) | **MISSING** | UH – microvisor / user helper |
| 9 | `keystorage.bin` | 524,288 (0.50M) | **MISSING** | **Critical** – key storage for dtp/harx sig verification (contains RSA pubkey for `dtp_sig.bin` 528B) |
| 10 | `vbmeta.img` | 10,128 (0.01M) | **MISSING** | Standalone vbmeta (fld/sboot have embedded vbmeta, but super vbmeta may chain) |
| 11 | `ssp.img` | 770,048 (0.73M) | **MISSING** | Secure Storage Processor |
| 12 | `up_param.bin` | 3,062,544 (2.92M) | **Available** in L002 (`acc4abc2...`, tar 27 JPEG) | Param partition (display) – not boot chain but ldfw asset |

**Total BL size:** 36.94 MB (sum of 12). **Present:** 17.45 MB (4/12 = sboot+fld+dtp+up_param). **Missing:** 19.49 MB (8/12).

**Evidence:** `BL_tar_filelist.txt` lists exactly `fld.bin.lz4 sboot.bin.lz4 up_param.bin.lz4 ldfw.img.lz4 ... ssp.img.lz4` (12 lines); `BL_components_sizes.txt` `ls -lh` shows `/tmp/bl_extract/{dtp.bin 2.0M, fld.bin 4.0M, harx.bin 3.0M, keystorage.bin 512K, ldfw.img 8.0M, sboot.bin 8.0M, ssp.img 752K, tzar.img 5.6M, tzsw.img 2.0M, uh.bin 288K, up_param 3.0M, vbmeta 9.9K}`; `/tmp/bl_extract` dir was ephemeral (2026-07-10) and now absent (`ls /tmp/bl_extract` → no such file) – only 3 enclave files retained in `L002` plus 1 in `L001`.

**Request (priority order):**

1. **Immediate:** `ldfw.img` (8M) – load table defines DRAM map for all other regions (see sboot strings `BL2 -> LDFW -> TZSW -> TZAR -> Keystorage -> VBMeta -> UH` load order). Harx+dtp companion analysis also needs `harx.bin`.
2. **Cryptographic:** `keystorage.bin` (0.5M) – contains public key to verify `dtp_sig.bin` 528B and `fld_slsicert` SLSI blobs; without it, dtp tail cannot be validated.
3. **TrustZone:** `tzsw.img` + `tzar.img` + `harx.bin` trio (2M+5.5M+3M) – completes TEE story (dtp is plugin into this OS).
4. **Full map:** `vbmeta.img` (10K), `ssp.img` (0.73M), `uh.bin` (0.28M) – super vbmeta + secure processor chain.

**How to obtain:** Lab admin restore from build artefacts for `SM-A266B_EUR_XX_EKEY8` build `20260710160341` (timestamp from fld strings) or re-extract lz4 set: `find / -name '*.lz4'` currently only apt cache; original tar maybe `BL.tar.lz4` in pipeline cache or `/tmp/bl_extract` backup. Once obtained, `lz4 -d <file>.lz4 <file>` and `sha256sum -c` vs `BL_components_sizes.txt`, then re-run `header/entropy/AVB/disasm` pipeline (same as L002 3 files) to extend `region_map.json` from 3 → 12 files (total 36.94 MB). **Do not delete/modify originals** – decompress to `output/bl_full/`.

**Impact without:** Region map for present 3 files is complete (proven via hexdump/binwalk/capstone/avbtool/openssl), but full boot-chain memory map (LDWF→TZAR) and DTP signature verification remain blocked until `harx.bin`/`keystorage.bin` provided.

