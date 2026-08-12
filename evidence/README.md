# evidence — BL_Tar_Region_Map (lab BL Tar, anciennement L002)

**Source lab:** `corpus/BL_Tar_Region_Map` (3 primaires dtp 2M, fld 4M, up_param 2.92M tar; anciennement `L002_region_map`)  
**Correspondance task-queue:** `task-queue L002` = *sboot interne* (`0xED000/FDT`), **pas** ce BL Tar — homonymie levée par renommage `L002 → BL_Tar_Region_Map` (commit `5162e41`).  
**Contenu léger (recommandé, sans raw .bin) :**

* `BL_Tar_Region_Map.json` (54K, 99 régions) — corpus `region_map.json` copié, `corpus_path` → `corpus/BL_Tar_Region_Map`
* `BL_Tar_Region_Map_compact.json` (27K, 2 régions agrégées up_param)
* `BL_Tar_Region_Map_REPORT.md` (40K, 551L) — `analysis/BL_Tar_Region_Map/REPORT.md` copié
* `L002.json` / `L002_compact.json` — aliases pour compat `task-queue L002 sboot region map` (si besoin de mapper, mais objet différent — voir `analysis/README.md` cross-dependency)

**Corpus léger poussé :** `corpus/BL_Tar_Region_Map/*.txt` (`BL_components_sizes.txt`, `BL_tar_filelist.txt`, `dtp_header_hexdump.txt`, `up_param_*.txt`, `region_map_summary.txt`), `corpus/BL_Tar_Region_Map/output/*.txt|*.pem|*.png` (capstone/disasm, `vbmeta_extracted.bin` → `fld_pubkey_converted.pem`, `entropy_*.png`), `output/up_param_jpegs/*.jpg` (27 JPEGs dérivés, ~2.7M — dérivés du tar, pas raw `*.bin`)

**Raw non poussés (ignorés `.gitignore:*.bin,*.img,*.lz4`) :** `dtp.bin` (2M `ecef4be4...`), `fld.bin` (4M `1cbec477...`), `up_param.bin` (2.92M `acc4abc2...`), `sboot.bin` (8M `cef4c0d...` via `corpus/L001_header_entry_stub/sboot.bin` + `corpus/shared/sboot.bin` symlink) — vérifiables via `sha256sum` (`region_map.json` contient hashes), `corpus/shared/README.md` explique.

**Repro :** `python3 analysis/BL_Tar_Region_Map/scripts/generate_region_map.py` + `avbtool info_image` + `openssl asn1parse` + `aarch64-linux-gnu-objdump` (voir `REPORT.md §8/§10`)

**Preuve légère vs complète :** Pour corpus complet `git add -f corpus/BL_Tar_Region_Map/*.bin` ou Git LFS (`*.bin filter=lfs` dans `.gitattributes`, `git lfs track`), ou `Release` — non fait par défaut pour éviter bloat 17M.

**Dataset HF :** https://huggingface.co/buckets/GwendalTsang/sam-a266b-fac/tree/slices — voir `corpus/BL_Tar_Region_Map/DATASET.md` pour `huggingface-cli download` / `wget`.
