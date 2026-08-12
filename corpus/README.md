# corpus — slices A266B

Slices BL extraits du firmware `A266BXXSBCZG2`.

**Dataset HF complet :** https://huggingface.co/buckets/GwendalTsang/sam-a266b-fac/tree/slices — `huggingface-cli download GwendalTsang/sam-a266b-fac --repo-type dataset --local-dir corpus/raw --include "slices/*"`

* `L001_header_entry_stub/` — sboot 8M EL3 (`cef4c0d...`)
* `BL_Tar_Region_Map/` (ex `L002_region_map`) — dtp 2M / fld 4M / up_param 2.92M tar + manifest 12 images (voir `BL_Tar_Region_Map/DATASET.md`)
* `shared/sboot.bin → ../L001_header_entry_stub/sboot.bin` — lien explicite pour L002 §11.2 dépendance

**Léger vs complet :** ce repo versionne `*.txt/*.json/*.png/*.pem/*.md` (léger), `*.bin` ignorés par `.gitignore` — raw vérifiable via `sha256` et re-téléchargeable HF.
