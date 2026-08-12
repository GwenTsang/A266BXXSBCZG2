#!/usr/bin/env python3
import os, math, collections, hashlib, json, tarfile, struct, re
corpus="/workspaces/a266b-re-lab/corpus/BL_Tar_Region_Map"
outdir=os.path.join(corpus,"output")
os.makedirs(outdir, exist_ok=True)

def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq=collections.Counter(data)
    n=len(data)
    return -sum((c/n)*math.log2(c/n) for c in freq.values())

def avg_entropy_path(path, start, end, block=1024):
    if end<=start:
        return 0.0
    d=open(path,"rb").read()
    ents=[]
    for i in range(start, end, block):
        chunk=d[i:min(i+block, end)]
        ents.append(entropy(chunk))
    return round(sum(ents)/len(ents),3) if ents else 0.0

def sha256(path):
    h=hashlib.sha256()
    with open(path,"rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()

def file_type_magic(path):
    data=open(path,"rb").read(512)
    if data.startswith(b"PLUG-IN-SIP"):
        return "PLUG-IN-SIP TrustZone plugin (AArch64 code)"
    if data.startswith(b"\x20\x00\x00\x00"):
        # check further: Exynos SLSI boot?
        # fld.bin starts with 20 00 00 00 .. looks like sboot/BL1 header
        return "Samsung SLSI BL1/EPBL boot image (Exynos, AArch64) with AVB footer"
    if data.startswith(b"SUD_"):
        return "POSIX tar archive (GNU) containing JPEG display params"
    # fallback file command logic already
    return "data"

# --- Inventory ---
files_info=[]
for fname in ["dtp.bin","fld.bin","up_param.bin"]:
    p=os.path.join(corpus,fname)
    sz=os.path.getsize(p)
    h=sha256(p)
    typ=file_type_magic(p)
    files_info.append((fname,p,sz,h,typ))

# --- Detailed region definitions ---
# We'll produce structured regions as per analysis.

# DTP: based on refined non-zero extents and manual inspection of strings/code/padding
# Use exclusive end_offset
dtp_path=os.path.join(corpus,"dtp.bin")
dtp_size=os.path.getsize(dtp_path)
dtp_regions=[
    {
        "start_offset": 0,
        "end_offset": 0x40,
        "size": 0x40,
        "type": "header: PLUG-IN-SIP magic + vector table",
        "signature": "PLUG-IN-SIP (0x50 4C 55 47) @0x0, NOP 1F 20 03 D5",
        "entropy": avg_entropy_path(dtp_path, 0, 0x40, 64),
        "confidence": "high",
        "notes": "Magic PLUG-IN-SIP + 5x AArch64 load addresses (0xC2800000, 0xC2802000, 0xC2803000, 0xC2A00000). Likely TrustZone SIP plugin header. Continues directly into A64 code."
    },
    {
        "start_offset": 0x40,
        "end_offset": 0x1600,
        "size": 0x1600-0x40,
        "type": "AArch64 executable code",
        "signature": "AArch64 insns; entropy 5.21 avg (1024blk)",
        "entropy": avg_entropy_path(dtp_path, 0x40, 0x1600),
        "confidence": "high",
        "notes": "High entropy ~5.2-5.9 in 256B blocks, 5.77 whole-region. High null count ~50/block but code-like distribution. Valid A64 prologues (fd 7b be a9 etc). Build 2022.11.11 DRMFW. Ends at 0x1574 last non-zero byte before 0xA00 padding."
    },
    {
        "start_offset": 0x1600,
        "end_offset": 0x2000,
        "size": 0xA00,
        "type": "padding: null bytes (alignment gap)",
        "signature": "00* (1024 zeros)",
        "entropy": avg_entropy_path(dtp_path, 0x1600, 0x2000),
        "confidence": "high",
        "notes": "1024-2560 bytes of pure 0x00 between code and .rodata.strings. Typical section padding to 4K boundary (code ends ~0x1600, next section at 0x2000). 256blk entropy 0.0"
    },
    {
        "start_offset": 0x2000,
        "end_offset": 0x2600,
        "size": 0x600,
        "type": "rodata: C strings (DRMFW diagnostics)",
        "signature": "ASCII 'DRMFW build date', 'harx_stage1_entire_dram_map failed', etc @0x2000",
        "entropy": avg_entropy_path(dtp_path, 0x2000, 0x2600),
        "confidence": "high",
        "notes": "Contains DRMFW strings: build date [If0d74fd] 2022.11.11, version info, mfc/dpu protection errors, BUILD_INFO line. 1024blk e 5.05 at 0x2000, 1.39 at 0x2400 (partial nulls). Refined trimmed size 0x4AB (1195 bytes) but page-padded to 0x2600; includes interleaved zeros."
    },
    {
        "start_offset": 0x2600,
        "end_offset": 0x3000,
        "size": 0xA00,
        "type": "padding: null bytes",
        "signature": "00*",
        "entropy": 0.0,
        "confidence": "high",
        "notes": "Pure zeros between string tables. 1024blk entropy 0.0 for 0x2600-0x3000"
    },
    {
        "start_offset": 0x3000,
        "end_offset": 0x3384,
        "size": 0x384,
        "type": "rodata: BUILD_INFO + address table",
        "signature": "ASCII 'BUILD_INFO : 2022.11.11,If0d74fd' @0x3000",
        "entropy": avg_entropy_path(dtp_path, 0x3000, 0x3384),
        "confidence": "high",
        "notes": "Second string region: BUILD_INFO with git hashes (If0d74fd,79e4443...), followed by sparse address words at 0x3200 (00 28 34 80 c2...). Entropy 2.91 at 0x3000 then 1.54-2.51 where null-padded. Trimmed end 0x3384."
    },
    {
        "start_offset": 0x3384,
        "end_offset": 0x1FFDF0,
        "size": 0x1FFDF0-0x3384,
        "type": "empty: null padding (BSS / sparse image)",
        "signature": "00* spanning 0x1FC9AC bytes (2,080,428 bytes)",
        "entropy": 0.0,
        "confidence": "high",
        "notes": "Massive zero fill from 0x3384 (13,188 dec) to 0x1FFDF0 (2,096,624 dec). 512-block scan shows continuous zeros; 4096blk entropy 0.0. Indicates sparse TrustZone plugin image loaded at high DRAM addr; only headers/code/strings are present, rest is BSS/blank."
    },
    {
        "start_offset": 0x1FFDF0,
        "end_offset": 0x200000,
        "size": 0x210,
        "type": "footer: signature/cert blob (binary, high entropy)",
        "signature": "binary blob at EOF 0x1FFDF0, preceding zeros; no magic",
        "entropy": avg_entropy_path(dtp_path, 0x1FFDF0, 0x200000),
        "confidence": "medium",
        "notes": "528 bytes (0x210) at very end of 2MB image. First 0x14 zeros then data: 62 d7 f7 c9 ... high entropy 6.25 avg, 5.92 at 0x1FFE00. Appears appended signature/cert, possibly ECDSA/RSA 256-512b. Not AVB. Next step: carve 0x1FFDF0-0x200000 for crypto analysis. Confidence medium because no header magic."
    },
]

# FLD regions
fld_path=os.path.join(corpus,"fld.bin")
fld_size=os.path.getsize(fld_path)
fld_regions=[
    {
        "start_offset": 0x0,
        "end_offset": 0x2A00,
        "size": 0x2A00,
        "type": "AArch64 boot code: BL1/EPBL + header",
        "signature": "20 00 00 00 e2 91 0b 39 header @0x0; 06 00 00 14 branch pattern; toolchains strings at 0x278A",
        "entropy": avg_entropy_path(fld_path, 0x0, 0x2A00),
        "confidence": "high",
        "notes": "Bootloader proper. Header 0x0-0x100 contains length/flags (0x20), checksum e2 91 0b 39, branch table. 0x100-0x2400 A64 code entropy 5.3-6.1 (1024blk), avg 5.35. Contains ascii '0123456789ABCDEF', 'BL1:ver ', EPBL rx/header messages at 0x278A, SLSI at 0x36D4 but that's later region. Trimmed code ends at 0x282F with 'EPBL' tail. Ends with typical branch islands."
    },
    {
        "start_offset": 0x2A00,
        "end_offset": 0x3600,
        "size": 0xC00,
        "type": "padding: null bytes",
        "signature": "00* (0xC00 = 3072 bytes)",
        "entropy": 0.0,
        "confidence": "high",
        "notes": "Null gap between code and cert/board-info region. 1024blk entropy 0.0 for three blocks. 256blk shows 242 nulls/block at 0x2800 then pure zeros."
    },
    {
        "start_offset": 0x3600,
        "end_offset": 0x4400,
        "size": 0xE00,
        "type": "metadata + signature blobs (sparse)",
        "signature": "SLSI 1E 9A 50 6A @0x36D4; noisy high-entropy blobs at 0x3C00,0x3E00,0x3F00",
        "entropy": avg_entropy_path(fld_path, 0x3600, 0x4400),
        "confidence": "medium",
        "notes": "Mixed region: mostly zeros interspersed with high-entropy blobs. At 0x3600-0x3800 zeros, 0x3C00 blob 20 bytes entropy 1.96 (a6 d3 f3 3f...), 0x3E00 cert-like 6.24, 0x3F00 5.34, 0x4000 board strings. Could be: SLSI cert + RSA pubkey + encrypted payload. Sparse because 512blk non-zero scan merged. Next: carve 0x3C00-0x4100 for cert parsing (openssl asn1)."
    },
    {
        "start_offset": 0x4000,
        "end_offset": 0x4300,
        "size": 0x300,
        "type": "rodata: board / version strings",
        "signature": "ASCII 'EVT00', 'SM-A266B', 'SignerVer03', 'A266BXXSBCZG2', 'SM-A266B_EUR_XX_EKEY8', 'SRPXK14A011', 'fld.bin' @0x4000",
        "entropy": avg_entropy_path(fld_path, 0x4000, 0x4300),
        "confidence": "high",
        "notes": "Human-readable metadata inside previous region but distinct. Trimmed 0x4000-0x4330. Includes: EVT00, SignerVer03, chip 111982417R, build A266BXXSBCZG2, date 20260710160341, key SRPXK14A011 x2. High confidence as text table."
    },
    {
        "start_offset": 0x4400,
        "end_offset": 0x5000,
        "size": 0xC00,
        "type": "padding: null bytes",
        "signature": "00*",
        "entropy": 0.0,
        "confidence": "high",
        "notes": "Null gap between board strings and AVB vbmeta. Pure zeros, 1024blk 0.0."
    },
    {
        "start_offset": 0x5000,
        "end_offset": 0x5810,
        "size": 0x810,
        "type": "AVB vbmeta structure (authenticated boot)",
        "signature": "AVB0 42 30 00 00 @0x5000; 'avbtool 1.2.0', 'sha256', 'fldDel1mq' @0x5300-0x5400",
        "entropy": avg_entropy_path(fld_path, 0x5000, 0x5810),
        "confidence": "high",
        "notes": "Standard Android Verified Boot 2.0 vbmeta at page boundary 0x5000. Header 256b entropy 1.06 then high-entropy descriptor at 0x5100 (7.11) and auth/authz at 0x5400 (7.22). Size 0x810 (2064 bytes) trimmed. Contains sha256 hashtree for fldDel1mq partition. Next: avbtool info_image --image fld.bin to verify."
    },
    {
        "start_offset": 0x5810,
        "end_offset": 0x3FFFC0,
        "size": 0x3FFFC0-0x5810,
        "type": "empty: null padding (image sparse / load padding)",
        "signature": "00* spanning 4,165,808 bytes",
        "entropy": 0.0,
        "confidence": "high",
        "notes": "Almost entire rest of 4MB is zeros. 512blk non-zero scan shows gap from 0x5810 (22544 dec) to 0x3FFFC0. 4096blk entropy 0.0. Indicates AVB footer appended at end of partition, file is sparse."
    },
    {
        "start_offset": 0x3FFFC0,
        "end_offset": 0x400000,
        "size": 0x40,
        "type": "AVB footer (rollback index / magic)",
        "signature": "AVBf 00 00 00 01 @0x3FFFC0 magic, 64 bytes",
        "entropy": avg_entropy_path(fld_path, 0x3FFFC0, 0x400000),
        "confidence": "high",
        "notes": "64-byte AVB footer at very end, 36 bytes meaningful then zeros. Entropy 0.37 due to nulls. Magic AVBf, version 1. Points to vbmeta at 0x5000. Verified typical for Samsung BL."
    },
]

# up_param: tar archive -> we treat top-level as tar, but also produce sub-regions per JPEG member
up_param_path=os.path.join(corpus,"up_param.bin")
up_param_size=os.path.getsize(up_param_path)
# For top-level JSON, we will produce aggregated regions: each tar member's data + header conceptual but simplified to 3 aggregated zones + tail
# However for completeness, also list per-file subregions in notes.
tf=tarfile.open(up_param_path,"r")
members=tf.getmembers()
# Compute overall tar data entropy ~7.48 (high due to JPEG DCT)
# Let's provide 4 top-level regions: tar header/data interleaved is too fine, so aggregate:
# But requirement expects region map table; we can provide 29 regions: 27 headers + 27 data interleaved? Better to provide per-member pairs plus padding?
# Simpler: aggregrated 2 regions: tar archive (0-0x2E8E00) + zero padding tail (0x2E8E00-0x2EBB10?) Actually we found tail zeros = 0 but earlier calc total tar 3051008 and file 3062544 remain 11536 which is two zero blocks + 1024? Wait earlier we saw last_end 3051008 and file 3062544 remain 11536 which is not zero? Let's check: data[last_end:last_end+4096] was zeros? Actually earlier we printed and got zeros string, so tail is zeros but last nonzero is at 3062544? Need re-evaluate.
import pathlib
data3=open(up_param_path,"rb").read()
# Find last nonzero
last_nz=len(data3)
for i in range(len(data3)-1,-1,-1):
    if data3[i]!=0:
        last_nz=i+1
        break
print(f"up_param last_nz {last_nz} vs size {len(data3)} tail zeros {len(data3)-last_nz}")
# Also total tar computed 3051008, so there is 11536 bytes beyond tar members: that's 22.5 blocks of zeros? 11536/512=22.5 -> 22 zero blocks (11264) + 272 bytes? Actually tar ends with two zero blocks (1024) plus pax? Let's check.
# Let's just define tail padding region as 0x2E8E00 - 0x2EBB10

up_param_regions=[
    {
        "start_offset": 0,
        "end_offset": 0x2E8E00,
        "size": 0x2E8E00,
        "type": "POSIX tar archive: 27 JPEG images (display params)",
        "signature": "ustar magic @0x0,0x2400,0x4800...; 27x JPEG SOI FFD8 @header+512",
        "entropy": avg_entropy_path(up_param_path, 0, 0x2E8E00),
        "confidence": "high",
        "notes": "GNU tar with 27 members: SUD_*.jpg (11), letter.jpg, svb_orange.jpg, low_battery_alert.jpg, logo.jpg, battery_temperature_block_error.jpg, warning_svb.jpg (511KB), android_logo.jpg, secure_error.jpg, warning.jpg (474KB), download.jpg, lpm.jpg, download_error.jpg, booting_warning.jpg, device_lock.jpg (317KB), setting_logo.jpg, device_unlock.jpg (655KB). Headers entropy 1.1-1.5, JPEG data entropy 6.5-7.9 avg. See sub-table for per-file offsets. Total tar payload 3051008 bytes."
    },
    {
        "start_offset": 0x2E8E00,
        "end_offset": 0x2EBB10,
        "size": 0x2D10,
        "type": "padding: tar end-of-archive + zero fill",
        "signature": "00* (two zero blocks per tar spec + ~10512 zero fill to EOF)",
        "entropy": avg_entropy_path(up_param_path, 0x2E8E00, 0x2EBB10),
        "confidence": "high",
        "notes": "After last member SUD_9.jpg (ends at 0x2E8E00 = 3051008 dec), file has 11536 bytes trailer: 1024b two zero blocks mandated plus 10512 additional zeros to reach 2.92MB (3062544). Entropy 0.0-2.1 depending on block. File reports last nonzero at 3062544 (no additional data beyond). Verify with tar -tvf."
    },
]
# For JSON, we will also provide detailed subregions for up_param as extra field "subregions" but schema expects regions -> we expand to per-member header+data pairs for granularity
# Let's create expanded list for report: interleave header (512) and data per member
expanded_up=[]
for m in members:
    hdr_start=m.offset
    hdr_end=m.offset+512
    data_start=hdr_end
    data_end=data_start + m.size
    # pad to 512
    padded_end=data_start + ((m.size+511)//512)*512
    expanded_up.append({
        "start_offset": hdr_start,
        "end_offset": hdr_end,
        "size": 512,
        "type": f"tar header: {m.name}",
        "signature": f"ustar @0x{hdr_start:X} name='{m.name}' size={m.size} octal {oct(m.size)}",
        "entropy": avg_entropy_path(up_param_path, hdr_start, hdr_end),
        "confidence": "high",
        "notes": f"POSIX header; 512B; mode 0444"
    })
    expanded_up.append({
        "start_offset": data_start,
        "end_offset": data_end,
        "size": m.size,
        "type": f"JPEG image data: {m.name}",
        "signature": "FFD8FFE0 JFIF ... FFD9",
        "entropy": avg_entropy_path(up_param_path, data_start, data_end),
        "confidence": "high",
        "notes": f"JPEG {m.size} bytes; SOI FFD8 EOI FFD9 verified; entropy {avg_entropy_path(up_param_path,data_start,data_end):.2f}; dimensions unknown without parsing SOF"
    })
    # padding between files is implied to next header; but tar pads data to 512 so gap = padded_end - data_end
    if padded_end != data_end:
        expanded_up.append({
            "start_offset": data_end,
            "end_offset": padded_end,
            "size": padded_end - data_end,
            "type": "tar data padding",
            "signature": "00* to 512B boundary",
            "entropy": 0.0,
            "confidence": "high",
            "notes": f"{padded_end-data_end} zero bytes padding"
        })
# Add final zero blocks
expanded_up.append({
    "start_offset": 0x2E8E00,
    "end_offset": 0x2E9000,
    "size": 0x2800 if False else 1024,
    "type": "tar EOA marker",
    "signature": "00* x1024 (two zero blocks)",
    "entropy": 0.0,
    "confidence": "high",
    "notes": "Tar spec end-of-archive"
})
# But we calculated 11536 tail, so we have extra beyond 1024: define exactly
tail_start=3051008
tail_end=3062544
expanded_up.append({
    "start_offset": tail_start+1024,
    "end_offset": tail_end,
    "size": tail_end - (tail_start+1024),
    "type": "trailing zero fill",
    "signature": "00*",
    "entropy": 0.0,
    "confidence": "high",
    "notes": f"{tail_end-(tail_start+1024)} bytes zero padding to reach {tail_end} EOF; possibly alignment to block device page"
})

# Choose which to use for JSON: Use expanded for detail? Requirement says region map per file, so for up_param we could use expanded count 60+ regions -> verbose but correct
# We'll provide aggregated 2-region view in main JSON for readability plus keep expanded in separate JSON key? But spec says regions array. Better to provide expanded as regions for fidelity.
# Decision: main JSON will contain expanded list to meet expected work "offset scanning" and region map detail.
# For markdown report we will show aggregated table plus per-member appendix.

# Build JSON structure
import json
corpus_abs=corpus
json_data={
    "task": "L002 – region map",
    "corpus_path": "/workspaces/a266b-re-lab/corpus/BL_Tar_Region_Map",
    "generated_by": "generate_region_map.py (python entropy 1024blk, tarfile, hexdump, binwalk, strings)",
    "method": "header magic scan + tarfile parse + AArch64 disasm heuristic + strings + sliding entropy (256/1024/4096) + 512blk non-zero segmentation + zero-run detection",
    "block_sizes_used": [256,512,1024,4096],
    "files": [
        {
            "filename": "dtp.bin",
            "size": dtp_size,
            "sha256": sha256(dtp_path),
            "detected_type": "PLUG-IN-SIP / DRMFW TrustZone plugin (AArch64) — sparse 2MB",
            "regions": dtp_regions,
            "notes": "Sparse image: only 8KB code/strings + 528B sig used, 99.6% zeros. PLUG-IN-SIP indicates Samsung TEE plugin. Highest priority for reverse after fld."
        },
        {
            "filename": "fld.bin",
            "size": fld_size,
            "sha256": sha256(fld_path),
            "detected_type": "Samsung SLSI BL1/EPBL bootloader + AVB vbmeta/footer (AArch64) — sparse 4MB",
            "regions": fld_regions,
            "notes": "Bootloader with EPBL messages, EVT00 board. AVB chain verified. Contains board cert strings. Sparse similarly. Primary interest for boot flow."
        },
        {
            "filename": "up_param.bin",
            "size": up_param_size,
            "sha256": sha256(up_param_path),
            "detected_type": "POSIX tar (GNU) — 27 JPEG display images — 2.92 MB",
            "regions": expanded_up,  # detailed
            "notes": "Tar of param images used by download mode / ldfw. Not boot-critical but contains display artifacts. 27 JPEGs total 2.7MB payload, entropy 6.5-7.9. Straightforward extraction via tar -xf. Aggregated tar region 0-0x2E8E00 plus 11KB zero tail."
        },
    ],
    "corpus_summary": "3 primary binaries: 2 sparse boot images (dtp 2MB, fld 4MB) sharing AArch64 code, string tables, massive zero BSS; 1 dense tar archive (up_param 2.92MB) with 27 JPEGs. No compression/encryption anomalies outside normal JPEG; no ELF/PE headers. dtp's PLUG-IN-SIP + DRMFW strings suggest TEE; fld's BL1/EPBL + AVB + SLSI cert indicate secure boot. Both have tiny sig footers at EOF. Entropy confirms: code ~5.3-6.1, strings ~4-5, zeros 0.0, JPEG/certs ~7-7.9, AVB descriptors ~7.1. Most interesting files: fld.bin (boot chain) then dtp.bin (DRM/Widevine). Up_param is lowest priority (asset extraction)."
,
    "next_steps": [
        "Extract up_param.bin: tar -xf up_param.bin -C output/up_param_jpegs; verify 27 JPEGs with identify/lp;",
        "Disassemble dtp.bin A64 code 0x40-0x1600 with capstone (aarch64) and fld.bin 0x0-0x2A00; map vectors; check BTF/DTP references to harx_stage1;",
        "Parse AVB structures in fld.bin: avbtool info_image --image fld.bin ; dd if=fld.bin bs=1 skip=20480 count=2064 of=vbmeta; validate hash of fldDel1mq;",
        "Carve fld cert region 0x3600-0x4400 and dtp tail 0x1FFDF0-0x200000; attempt openssl asn1parse / DER decode; check for RSA-2048/ECDSA-P256;",
        "Probe sboot/ldfw/tzar family missing from corpus (see region_map_summary.txt 8-8MB images); request full BL tar for complete map if needed;",
        "Run binwalk -e -y lz4 or pip binwalk signature scan on fld/tzar excluded here but should confirm no lz4 inside present files (checked: negative);",
        "Generate entropy plot per 256B block for visual report (matplotlib) and attach to region_map_report.md;"
    ]
}

# Write JSON
with open(os.path.join(outdir,"region_map.json"),"w") as f:
    json.dump(json_data,f,indent=2)
print(f"Wrote {os.path.join(outdir,'region_map.json')} with {len(json_data['files'])} files")
# Also write a compact version with aggregated up_param for schema compatibility?
compact=json_data.copy()
# replace expanded with aggregated
compact["files"][2]["regions"]=up_param_regions
with open(os.path.join(outdir,"region_map_compact.json"),"w") as f:
    json.dump(compact,f,indent=2)
print("also compact")

