# Dataset source — corpus original

**Corpus brut complet (slices BL) :** https://huggingface.co/buckets/GwendalTsang/sam-a266b-fac/tree/slices

Pour futurs agents / repro :

```bash
# Option 1 — via huggingface_hub
pip install huggingface_hub
huggingface-cli download GwendalTsang/sam-a266b-fac --repo-type dataset --local-dir corpus/raw --include "slices/*"

# Option 2 — git lfs (si repo HF est git)
git clone https://huggingface.co/datasets/GwendalTsang/sam-a266b-fac corpus_hf && ls corpus_hf/slices

# Option 3 — wget direct (bucket)
wget https://huggingface.co/buckets/GwendalTsang/sam-a266b-fac/resolve/main/slices/BL_Tar_Region_Map.tar \
  -O /tmp/BL_Tar_Region_Map.tar && tar -tf /tmp/BL_Tar_Region_Map.tar | head
```

**Slices utilisés pour ce lab :**
- `corpus/BL_Tar_Region_Map/` (ancien `L002_region_map`) : `dtp.bin` 2M `ecef4be4...`, `fld.bin` 4M `1cbec477...`, `up_param.bin` 2.92M `acc4abc2...` + `BL_components_sizes.txt` / `BL_tar_filelist.txt` (12 images, 36.94M total, 8 manquants `ldfw 8M/tzar 5.5M/tzsw 2M/harx 3M/keystorage 0.5M/vbmeta 10K/ssp 0.73M/uh 0.28M`)
- `corpus/L001_header_entry_stub/sboot.bin` 8M `cef4c0d...` (seule source sboot, voir `corpus/shared/sboot.bin → ../L001_header_entry_stub/sboot.bin`)

**Règle .gitignore :** `*.bin/*.img/*.lz4` restent ignorés (bloat) — corpus léger (`*.txt/*.json/*.png/*.pem`) versionné, raw vérifiable via `sha256sum` (`region_map.json` contient hashes) et re-téléchargeable via HF ci-dessus.
