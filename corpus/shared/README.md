# corpus/shared — lien sboot partagé (L001 ↔ L002)

**But :** rendre explicite la dépendance cachée `L002 §11.2 dépend de L001` (source sboot unique).

- **Seule source sboot :** `corpus/L001_header_entry_stub/sboot.bin` (8 388 608 B, `cef4c0d065d4911385127f6b530619c62106ce2e2a1d82beb5c9574ad7cbed6c`, `Sep 2 2024 16:47:38 v2.6 s5e8835`) — `corpus/BL_Tar_Region_Map` n'en contient pas (cf. `BL_tar_filelist.txt:2` 12 images vs 3).
- **Symlink proposé :** `corpus/shared/sboot.bin → ../L001_header_entry_stub/sboot.bin` (créé localement, mais `.gitignore` `*.bin` l'ignore — `git check-ignore -v` → `*.bin` — donc non versionné par défaut).
- **Liens relatifs :**
  - depuis `corpus/BL_Tar_Region_Map/output/region_map_report.md` : `../../L001_header_entry_stub/sboot.bin`
  - depuis `analysis/BL_Tar_Region_Map/REPORT.md` : `../../corpus/L001_header_entry_stub/sboot.bin`
- **Vérif AVB partagée :** `L001 sboot` et `L002 fld` partagent clé RSA4096 `e559e2a59748626c5f90e5ced65b6628c6a92d99` (`avbtool info_image --image corpus/L001_header_entry_stub/sboot.bin` → `Header: same key e559…`, `Descriptor digest e984098b…`, `salt a78b862a…`; `fld.bin` → `salt 44656c316d…` `digest fc715f…`). Recalcul `sha256(salt||sboot[0:6099760])` OK.
- **Pourquoi `*.bin` reste ignoré :** voir `/.gitignore` — blobs 8M non versionnés pour éviter bloat (10GB tar.md5), mais docs `.md`/`.py` (`analysis/*/REPORT.md`, `analyze.py`) restent versionnés. Pour forcer le symlink versionné, ajouter `!corpus/shared/sboot.bin` (non fait ici volontairement) ou utiliser `git add -f`.
- **Cross-links :** `analysis/README.md §Cross-dependency L001 ↔ L002` ↔ `corpus/BL_Tar_Region_Map/region_map_report.md §11.2` footnote `Source sboot unique: corpus/L001_header_entry_stub/sboot.bin (8M, cef4c0d…)` ↔ `analysis/BL_Tar_Region_Map/REPORT.md §11.2`.

**Acceptance :**
```bash
grep -R "L001.*sboot\|L002.*fld\|corpus/shared" analysis/README.md
grep -n "seule source sboot\|shared/sboot" analysis/BL_Tar_Region_Map/REPORT.md || grep -n "seule source sboot\|shared/sboot" corpus/BL_Tar_Region_Map/output/region_map_report.md
ls -l corpus/shared/
git status  # reste commitable, pas de *.bin staged
git check-ignore -v corpus/shared/sboot.bin  # confirme *.bin bloqué
```
