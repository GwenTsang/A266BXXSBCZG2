# analysis

Déposez ici notebooks / scripts Ghidra headless / rizin.

Exemple:
- `L001_header_entry_stub/` -> headers BL (sboot s5e8835 EL3, 8M)
- `L002_region_map/` -> region map L002 (dtp.bin PLUG-IN-SIP, fld.bin SLSI+AVB, up_param.tar JPEGs) – 3 files, 8+8+60 regions, entropy, AVB, disasm A64, certs

## L002_region_map (2026-08-12)

**Corpus:** `corpus/L002_region_map` (3 primaires: dtp 2M, fld 4M, up_param 2.92M tar; 4/12 BL manifest, 8 missing lz4)
**Outputs:** `analysis/L002_region_map/REPORT.md` (40K) + `region_map.json` (54K, 99 regions) + `region_map_compact.json` (27K)
**Méthode:** header magic + tar parse + `binwalk` + `strings` + sliding entropy 256/1024/4096 + 512-block segmentation + A64 capstone/objdump + `avbtool.py` + `openssl asn1parse`

**Artifacts:**
- `artifacts/` – capstone/objdump disasm (dtp 1392 insns, fld 2334 insns), vbmeta_extracted.bin (AVB0), pubkey PEM (RSA4096 e559...), sig bins, entropy PNGs
- `scripts/generate_region_map.py` – repro JSON, `scripts/generate_plot.py` – entropy plots

**Résultats clés:** fld vérifié AVB hash `fldDel1mq` (salt+17200B sha256 = `fc715f...`), sboot bootloader `6099760B` même clé RSA4096 `e559...`, dtp PLUG-IN-SIP 528B tail custom (11/04/01), SLSI cert propriétaire non-DER, up_param 27 JPEGs (tar). Voir `REPORT.md` §10-13 pour disasm/AVB/ASN1/lz4 manquant.

**Next:** ldfw.img 8M + tzar/tzsw + harx + keystorage pour map complète 36.94M.
