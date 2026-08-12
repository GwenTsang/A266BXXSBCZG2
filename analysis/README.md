# analysis

Déposez ici notebooks / scripts Ghidra headless / rizin.

Exemple:
- `L001_header_entry_stub/` -> headers BL (sboot s5e8835 EL3, 8M) – seul EL3 + ELF side-cars, voir revue ci-dessous
- `BL_Tar_Region_Map/` -> region map L002 (dtp.bin PLUG-IN-SIP, fld.bin SLSI+AVB, up_param.tar JPEGs) – 3 fichiers, 8+8+60 régions, entropy, AVB, disasm A64, certs

## BL_Tar_Region_Map (2026-08-12)

**Corpus:** `corpus/BL_Tar_Region_Map` (3 primaires: dtp 2M, fld 4M, up_param 2.92M tar; 4/12 BL manifest, 8 missing lz4)
**Outputs:** `analysis/BL_Tar_Region_Map/REPORT.md` (40K, 551L) + `region_map.json` (54K, 99 régions) + `region_map_compact.json` (27K)
**Méthode:** header magic + tar parse + `binwalk` + `strings` + sliding entropy 256/1024/4096 + 512-block segmentation + A64 `capstone`/`objdump` + `avbtool.py` + `openssl asn1parse`

**Artifacts:**
- `artifacts/` – capstone/objdump disasm (dtp 1392 insns @0x40 vma C2800040 100%, fld 2334 insns @0x200 91.2%), `vbmeta_extracted.bin` (AVB0), pubkey PEM RSA4096 `e559...`, sig bins, entropy PNGs 3
- `scripts/generate_region_map.py` – repro JSON, `scripts/generate_plot.py` – plots

**Résultats clés:** fld vérifié AVB hash `fldDel1mq` (`salt+17200B sha256 = fc715f...73ab5`), sboot bootloader `6099760B` même clé RSA4096 `e559...` (`e98409...`), dtp PLUG-IN-SIP 528B tail custom `0B/04/01` (H1 RSA4096 sig), SLSI cert propriétaire non-DER (`30 82` scan négatif), up_param 27 JPEGs tar. Voir `REPORT.md` §10-13 pour disasm/AVB/ASN1/lz4 manquants.

**Next:** `ldfw.img` 8M + `tzar/tzsw` + `harx` + `keystorage` (0.5M critique) pour map complète 36.94M (8/12 manquants).

**Dataset HF :** https://huggingface.co/buckets/GwendalTsang/sam-a266b-fac/tree/slices — corpus brut `slices/` re-téléchargeable, voir `corpus/BL_Tar_Region_Map/DATASET.md` + `evidence/README.md`

## L001_header_entry_stub — Revue de pertinence (double review 2026-08-12)

**Verdict concordant des 2 subagents : `KEEP + UPDATE` — ne pas déprécier.** Confiance technique 0.86 / stratégique 0.88. L001 reste complémentaire à L002, pas redondant.

**Pourquoi garder — 3 forces vérifiées :**

1. **Seul échantillon sboot 8M (25% de couverture BL).** `corpus/L001_header_entry_stub/sboot.bin` 8 388 608 B `cef4c0d...` `Sep 2 2024 16:47:38 v2.6 s5e8835` est 1/4 images présentes (`sboot+fld+dtp+up_param`); `corpus/BL_Tar_Region_Map` ne contient pas sboot (`ls` négatif, `BL_tar_filelist.txt:2` 12 images vs L002=3). Perte = chaîne EL3 invérifiable. L002 §11.2 ré-importe L001 pour AVB cross-check (`e559...` shared-key).
2. **Détail EL3 entry stub unique.** AArch64 `0x20: ldr x0,#0x148; cbnz warm-reset; mov sp; bl #0x158; msr sctlr_el3=0x30C50830; vbar_el3=adr #0xB800; scr_el3=0x200238; mdcr_el3=0x40081008000; b #0x8b74` (`REPORT.md §4.2`, 0x144B annoté, validé `capstone` + `objdump --adjust-vma=0x20`). L002 `fld` n'a que 40 insns à `0x28` – zéro overlap. Plus `SLSI`/`SecureBoot:` strings `0x5DF4 Built` seule preuve de l'ordre `BL2→LDFW→TZSW→TZAR` cité `region_map_summary.txt:18`.
3. **Template négatif PE + ELFs side-cars (seul demo positif `ImageBase+Entry`).** `REPORT.md §2.1/§2.4` gère `pefile.PEFormatError: DOS Header magic not found` (header_len `0x98` LE, `head` magic `0x08`), pseudo-section table (` .header 0x98 / .fdt 0xED000 / .elf0 0x2A7C78`), et 2 ELF `ET_DYN` `EM_AARCH64 183` `e_entry 0x42C4/0x21AC` `.text 0x2C04/459C & 0x1AEC/37A8` (`pyelftools`/`lief`, `file off 0x2AAF3C/0x2AF504`, `BTI 5f2403d5 ffc300d1` guard). Réutilisable vs stub 6 lignes.

**Risques / faiblesses à corriger — 3 points :**

1. **AVB manquant – devenu obsolète.** `REPORT.md` ne mentionne pas AVB alors que `sboot.bin` porte footer vérifié `Image 8388608 Original 6099760 VBMeta@6103040 size 2112` même `SHA256_RSA4096 pubkey sha1 e559e2a59748626c5f90e5ced65b6628c6a92d99` que `fld.bin` (`L002 REPORT §11.2`, `hash salt||sboot[0:6099760]=e984098b...` recomputé). Consommateurs croient sboot non signé et manquent le trust anchor unifié.
2. **Inexactitudes header/code.** `analyze.py:168` inverse BE/LE (`'head' if BE==0x68656164` alors que `BE=0x64616568`, `LE=0x68656164= head`; `REPORT.md:107` correct → code/report divergent). `SCTLR` typo `0x30c500830` (`REPORT.md:240`) vs `0x30C50830` (`:408`, correct `mov #0x830; movk #0x30c5<<16`). `0x7600000` load-hint jamais réconcilié avec L002 `C2800000` ni `Original size`.
3. **Fragilités `analyze.py` + `.gitignore` silencieux.** `try_pe` mappe `Machine 0x14c (i386) → Cs(X86,64)` (devrait `CS_MODE_32`, `mode` inutilisé) + garde dupliquée `if addr-off>0x80` tronque; `data[built_off+len+1:...]` / `blob[data[off:off+0x8000]]` fragile pour `ldfw/tzsw` futurs. `.gitignore` `*.bin/*.img/*.lz4` ⇒ `analysis/L001_header_entry_stub/` non versionné (`git log -- analysis/` = `eea7464 init` seulement) – risque working-dir-only.

**Next-step concret (~1h) — Keep corpus, update docs + patch :** Insérer `REPORT.md §2.5 AVB & cross-ref L002` (30 lignes : `avbtool info_image --image corpus/L001_header_entry_stub/sboot.bin` + `hashlib` `e98409...`, phrase `L001 sboot et L002 fld partagent RSA4096 e559… ; L001 reste autorité sboot 8M EL3 + ELF side-cars, L002 pour fld/dtp/up_param`), corriger `SCTLR→0x30C50830` et `analyze.py:168 ('head' if LE==0x68656164)` + `analyze.py:126-130 i386→CS_MODE_32`, puis cross-links bidirectionnels : `L001 REPORT §1 footnote → L002 .../output/region_map_report.md §11.2` et `L002 §11.2 footnote → corpus/L001_header_entry_stub/sboot.bin (seule source sboot)`; option `corpus/shared/sboot.bin` symlink plus tard. Voir artifacts L002 `fld_pubkey_converted.pem` réutilisé.

---

## Cross-dependency L001 ↔ L002 (source sboot unique)

**L001 ↔ L002 — dépendance explicite :** `L001 sboot.bin` (8M, `cef4c0d065d4911385127f6b530619c62106ce2e2a1d82beb5c9574ad7cbed6c`) ↔ `L002 fld.bin` (4M, AVB `e559e2a59748626c5f90e5ced65b6628c6a92d99` RSA4096 partagée) — `corpus/L001_header_entry_stub/sboot.bin` est la **seule source sboot** (corpus/BL_Tar_Region_Map n'en contient pas).

- **Lien corpus/shared :** `corpus/shared/sboot.bin → ../L001_header_entry_stub/sboot.bin` (symlink) ou, si `.gitignore` `*.bin` bloque, voir `corpus/shared/README.md` — rend le cross-dependency explicite.
- **L002 §11.2 dépend de L001 :** AVB cross-check `sboot`/`fld` même clé `e559…` vérifié `avbtool info_image` + `sha256(salt||sboot[0:6099760])=e984098b…` (voir `analysis/BL_Tar_Region_Map/REPORT.md §11.2` ou `corpus/BL_Tar_Region_Map/output/region_map_report.md §11.2`).
- **Accès relatif depuis L002 :** `../../L001_header_entry_stub/sboot.bin` (depuis `corpus/BL_Tar_Region_Map/output/`) / `../../corpus/L001_header_entry_stub/sboot.bin` (depuis `analysis/BL_Tar_Region_Map/`).
- **Vérif :** `grep -R "L001.*sboot\|L002.*fld\|corpus/shared" analysis/README.md` et `grep -n "seule source sboot\|shared/sboot" analysis/BL_Tar_Region_Map/REPORT.md`.
