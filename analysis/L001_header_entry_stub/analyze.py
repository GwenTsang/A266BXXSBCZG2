#!/usr/bin/env python3
"""
L001 – header + entry stub
Mission: list binaries in L001_header_entry_stub, parse PE headers via pefile,
extract AddressOfEntryPoint and disassemble entry stub via capstone.

This script handles two realities:
  1. The corpus at corpus/L001_header_entry_stub/ (and symlink L001_header_entry_stub/) contains
     Samsung SBOOT binaries (raw AArch64 EL3), NOT PE/COFF. pefile will raise
     PEFormatError: 'DOS Header magic not found.' – this is expected and reported.
  2. For non-PE blobs we fall back to manual header decode + ARM64 capstone,
     plus ELF embedded analysis (found at 0x2A7C78 / 0x2AE358) via lief/pyelftools.

Usage:
  python analysis/L001_header_entry_stub/analyze.py
  python analysis/L001_header_entry_stub/analyze.py --disasm-bytes 64
"""
import argparse
import hashlib
import struct
import pathlib
import io
import sys

# --- resolve corpus path (both local and corpus/ prefix) ---
POSSIBLE_ROOTS = [
    pathlib.Path("L001_header_entry_stub"),
    pathlib.Path("corpus/L001_header_entry_stub"),
    pathlib.Path(__file__).parent,  # when copied
]
CORPUS = next((p for p in POSSIBLE_ROOTS if p.is_dir()), None)
if CORPUS is None:
    # fallback: search workspace
    for cand in pathlib.Path(".").rglob("sboot.bin"):
        if "L001" in str(cand):
            CORPUS = cand.parent
            break
if CORPUS is None:
    print("[!] Could not locate L001_header_entry_stub directory", file=sys.stderr)
    sys.exit(1)

print(f"[+] Corpus: {CORPUS.resolve()} – {len(list(CORPUS.iterdir()))} entries")

import pefile
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_ARCH_X86, CS_MODE_64
from capstone import CS_ARCH_ARM, CS_MODE_ARM as CS_MODE_ARM32

try:
    import lief
    HAS_LIEF = True
except ImportError:
    HAS_LIEF = False
try:
    from elftools.elf.elffile import ELFFile
    HAS_PYELF = True
except ImportError:
    HAS_PYELF = False

def sha256(p: pathlib.Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()

def try_pe(path: pathlib.Path):
    """Attempt PE parse, return dict with header summary or error."""
    info = {"path": str(path), "size": path.stat().st_size, "sha256": sha256(path)}
    try:
        pe = pefile.PE(str(path), fast_load=False)
        info["is_pe"] = True
        # Machine
        mach = pe.FILE_HEADER.Machine
        mach_str = pefile.MACHINE_TYPE.get(mach, f"UNKNOWN({hex(mach)})")
        info["machine"] = f"{mach_str} ({hex(mach)})"
        info["arch"] = mach_str
        # Subsystem
        subsys = pe.OPTIONAL_HEADER.Subsystem
        subsys_str = pefile.SUBSYSTEM_TYPE.get(subsys, f"UNKNOWN({subsys})")
        info["subsystem"] = f"{subsys_str} ({subsys})"
        info["timestamp"] = pe.FILE_HEADER.TimeDateStamp
        try:
            import datetime
            info["timestamp_str"] = datetime.datetime.utcfromtimestamp(pe.FILE_HEADER.TimeDateStamp).isoformat() + "Z"
        except Exception:
            info["timestamp_str"] = str(info["timestamp"])
        info["entry_rva"] = hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        info["image_base"] = hex(pe.OPTIONAL_HEADER.ImageBase)
        info["sections"] = []
        for sec in pe.sections:
            name = sec.Name.decode(errors="ignore").rstrip("\x00")
            info["sections"].append({
                "name": name,
                "vaddr": hex(sec.VirtualAddress),
                "vsize": hex(sec.Misc_VirtualSize),
                "raw_size": hex(sec.SizeOfRawData),
                "raw_ptr": hex(sec.PointerToRawData),
                "chars": hex(sec.Characteristics),
            })
        # Imports / Exports
        try:
            pe.parse_data_directories()
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                info["imports"] = [e.dll.decode() for e in pe.DIRECTORY_ENTRY_IMPORT]
            else:
                info["imports"] = []
            if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
                info["exports"] = [exp.name.decode() if exp.name else f"ord{exp.ordinal}" for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols]
            else:
                info["exports"] = []
        except Exception as e:
            info["imports"] = [f"<parse error: {e}>"]
            info["exports"] = []
        # Entry stub extraction
        ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        # Find section containing entry
        entry_bytes = None
        for sec in pe.sections:
            if sec.VirtualAddress <= ep_rva < sec.VirtualAddress + sec.Misc_VirtualSize:
                off = sec.PointerToRawData + (ep_rva - sec.VirtualAddress)
                entry_bytes = pe.__data__[off:off+64]
                info["entry_section"] = sec.Name.decode(errors="ignore").rstrip("\x00")
                info["entry_file_offset"] = hex(off)
                break
        if entry_bytes is None:
            entry_bytes = pe.__data__[ep_rva:ep_rva+64] if ep_rva < len(pe.__data__) else b""
        info["entry_stub_hex"] = entry_bytes.hex() if entry_bytes else ""
        info["entry_stub_bytes_len"] = len(entry_bytes) if entry_bytes else 0
        # Disasm via capstone
        arch = CS_ARCH_X86 if mach in [0x14c, 0x8664] else CS_ARCH_ARM64
        mode = CS_MODE_64 if mach == 0x8664 else CS_MODE_ARM
        # x86 vs arm fallback: try autodetect
        if arch == CS_ARCH_X86:
            md = Cs(CS_ARCH_X86, CS_MODE_64)
        else:
            md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        info["disasm"] = []
        for ins in md.disasm(entry_bytes, pe.OPTIONAL_HEADER.ImageBase + ep_rva):
            info["disasm"].append(f"0x{ins.address:x}: {ins.mnemonic:8} {ins.op_str:30} ; {ins.bytes.hex()}")
        info["pe_error"] = None
    except pefile.PEFormatError as e:
        info["is_pe"] = False
        info["pe_error"] = f"PEFormatError: {e}"
        info["arch"] = "UNDETECTED (pefile refused)"
        info["subsystem"] = "N/A"
        info["timestamp"] = None
        info["entry_rva"] = None
        info["imports"] = []
        info["exports"] = []
    except Exception as e:
        info["is_pe"] = False
        info["pe_error"] = f"{type(e).__name__}: {e}"
    return info

def manual_sboot_header(path: pathlib.Path):
    """Manual decode for Samsung SBOOT raw binary (header_len 0x98, AArch64 entry at 0x20)."""
    data = path.read_bytes()
    hdr = data[:0x98]
    if len(hdr) < 0x98:
        return {"error": "too small for sboot header"}
    header_len = struct.unpack('<I', hdr[0:4])[0]
    magic1 = struct.unpack('<I', hdr[4:8])[0]
    magic_head = hdr[8:12]  # 'daeh' LE -> 'head' BE
    field_10 = struct.unpack('<I', hdr[0x10:0x14])[0]
    field_18 = struct.unpack('<I', hdr[0x18:0x1c])[0]  # often load addr low 32
    built_off = data.find(b'Built :')
    built_str = ""
    version_str = ""
    if built_off != -1:
        built_str = data[built_off:built_off+64].split(b'\x00')[0].decode(errors="ignore")
        # next string after NUL is version
        rest = data[built_off+len(built_str)+1:built_off+200].split(b'\x00')[0].decode(errors="ignore")
        version_str = rest
    return {
        "header_len": f"{header_len} (0x{header_len:x})",
        "magic1": f"{hex(magic1)} (bytes {hdr[4:8].hex()} -> ascii {hdr[4:8]!r})",
        "magic_head": f"{hdr[8:12]!r} LE {struct.unpack('<I', hdr[8:12])[0]:#x} BE {struct.unpack('>I', hdr[8:12])[0]:#x} ('head' if BE==0x68656164)",
        "field_0x10": f"{hex(field_10)} LE {field_10} / BE {struct.unpack('>I', hdr[0x10:0x14])[0]:#x}",
        "field_0x14": f"{hex(struct.unpack('<I', hdr[0x14:0x18])[0])}",
        "field_0x18_load_hint": f"{hex(field_18)} ({field_18}) – candidate SRAM/DRAM load base low32 (real base 0x7600000 seen in FDT?)",
        "field_0x1c": f"{hex(struct.unpack('<I', hdr[0x1c:0x20])[0])}",
        "built": built_str,
        "version": version_str,
        "sha256": hashlib.sha256(data).hexdigest(),
        "file_magic": "OpenPGP Public Key (misdetected) – actually Samsung SBOOT EL3 raw",
        "arch_expected": "AArch64 (ARMv8-A, EL3)",
        "entry_offset_hint": "0x20 (inside header region, first AArch64 code after 0x98) – see sboot_header_info.txt preview",
    }

def disasm_arm64_entry(path: pathlib.Path, offset=0x20, size=0x200, base_va=0x20):
    data = path.read_bytes()
    code = data[offset:offset+size]
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = False
    out=[]
    for insn in md.disasm(code, base_va):
        out.append((insn.address, insn.mnemonic, insn.op_str, insn.bytes.hex()))
    return out

def analyze_embedded_elfs(sboot_path: pathlib.Path):
    data = sboot_path.read_bytes()
    results=[]
    for off in [0x2A7C78, 0x2AE358]:
        if off+0x40 > len(data):
            continue
        if data[off:off+4] != b'\x7fELF':
            continue
        blob = data[off:off+0x8000]
        info = {"file_offset": hex(off)}
        if HAS_PYELF:
            elffile = ELFFile(io.BytesIO(blob))
            info["e_entry"] = hex(elffile.header['e_entry'])
            info["e_type"] = elffile.header['e_type']
            info["e_machine"] = elffile.header['e_machine']  # 183 = AArch64
            secs=[]
            for s in elffile.iter_sections():
                secs.append(f"{s.name:20} sh_addr={hex(s['sh_addr'])} sh_offset={hex(s['sh_offset'])} size={hex(s['sh_size'])}")
            info["sections"] = secs
            # find .text and disasm entry
            for sec in elffile.iter_sections():
                if sec.name=='.text':
                    sec_off = sec['sh_offset']
                    sec_addr = sec['sh_addr']
                    entry = elffile.header['e_entry']
                    entry_off_blob = sec_off + (entry - sec_addr)
                    entry_off_global = off + entry_off_blob
                    code = data[entry_off_global:entry_off_global+64]
                    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
                    dis=[]
                    for insn in md.disasm(code, entry):
                        dis.append(f"0x{insn.address:x}: {insn.mnemonic:8} {insn.op_str:30} ; {insn.bytes.hex()}")
                    info["entry_disasm"] = dis
                    info["entry_file_offset"] = hex(entry_off_global)
                    break
        if HAS_LIEF:
            import tempfile, os
            with tempfile.NamedTemporaryFile(delete=False, suffix=".elf") as f:
                f.write(blob)
                fname=f.name
            try:
                elf = lief.parse(fname)
                info["lief_entry"] = hex(elf.header.entrypoint)
                info["lief_arch"] = str(elf.header.machine_type)
            finally:
                os.unlink(fname)
        results.append(info)
    return results

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--disasm-bytes", type=int, default=0x40, help="bytes of entry stub to dump")
    args = ap.parse_args()

    print("="*78)
    print("L001 – header + entry stub  –  PE + capstone sweep")
    print("="*78)

    # Step 1: Exploration
    print("\n[1] Exploration and Identification")
    print(f"    Dir: {CORPUS} (resolved {CORPUS.resolve()})")
    for p in sorted(CORPUS.iterdir()):
        sz = p.stat().st_size
        magic = p.read_bytes()[:16].hex() if p.is_file() and sz>0 else ""
        ftype = ""
        try:
            import subprocess
            out = subprocess.check_output(["file", "-b", str(p)], text=True).strip()
            ftype = out
        except Exception:
            ftype = "?"
        print(f"      {p.name:30} {sz:10} bytes  magic={magic[:32]:32}  file={ftype}")

    # Step 2: Header (PE) Reading via pefile
    print("\n[2] Header (PE) Reading and Analysis – pefile")
    pe_results = []
    for p in sorted(CORPUS.iterdir()):
        if not p.is_file():
            continue
        # Attempt PE only on .bin and .exe/.dll etc; skip .txt
        if p.suffix not in [".bin", ".exe", ".dll", ".sys", ""]:
            # also skip .txt etc but still show that pefile would fail
            if p.suffix in [".txt", ".sha256"]:
                continue
        res = try_pe(p)
        pe_results.append(res)
        print(f"\n    ── {p.name} ──")
        print(f"       SHA256: {res['sha256'][:16]}…  size {res['size']}")
        if res["is_pe"]:
            print(f"       PE: YES  Machine={res['machine']}  Subsystem={res['subsystem']}")
            print(f"       Timestamp: {res['timestamp_str']} ({res['timestamp']})")
            print(f"       ImageBase: {res['image_base']}  AddressOfEntryPoint: {res['entry_rva']} (section {res.get('entry_section')})")
            print(f"       Sections ({len(res['sections'])}):")
            for s in res['sections']:
                print(f"         {s['name']:8} VA {s['vaddr']:10} VSize {s['vsize']:10} RawSize {s['raw_size']:10} @ {s['raw_ptr']}")
            print(f"       Imports: {res['imports'][:5]}")
            print(f"       Exports: {res['exports'][:5]}")
            print(f"       Entry stub ({res['entry_stub_bytes_len']} bytes @ {res.get('entry_file_offset')}): {res['entry_stub_hex'][:64]}…")
            for line in res['disasm'][:8]:
                print(f"         {line}")
        else:
            print(f"       PE: NO – {res['pe_error']}")
            print(f"       → Raw binary, not COFF/PE (DOS magic MZ missing). Treated as AArch64 SBOOT.")

    # Fallback manual header for sboot.bin (raw)
    sboot_bin = CORPUS / "sboot.bin"
    if sboot_bin.exists():
        print("\n[2b] Manual header decode (non-PE – Samsung SBOOT)")
        man = manual_sboot_header(sboot_bin)
        for k,v in man.items():
            print(f"       {k:25} = {v}")

        # Embedded ELF scan
        print("\n[2c] Embedded ELF artifacts (binwalk reveals at 0x2A7C78 / 0x2AE358)")
        for info in analyze_embedded_elfs(sboot_bin):
            print(f"       ELF @ {info['file_offset']}  entry={info.get('e_entry')}  machine={info.get('e_machine')} type={info.get('e_type')}")
            for s in info.get("sections", [])[:6]:
                print(f"         sec {s}")
            print(f"       Entry file offset {info.get('entry_file_offset')}")
            for d in info.get("entry_disasm", [])[:6]:
                print(f"         {d}")

    # Step 3+4: Entry Stub Extraction + Disassembly (capstone)
    print("\n[3+4] Entry Stub Extraction & Local Disassembly (capstone AArch64)")
    # For PE files, already did extraction via RVA. For raw, use offset 0x20 and also 0x98
    candidates = []
    if sboot_bin.exists():
        candidates.append((sboot_bin, 0x20, 0x200, "SBOOT EL3 entry stub at file 0x20 (AArch64)"))
        candidates.append((sboot_bin, 0x98, 0x200, "SBOOT post-header code at file 0x98"))
        # Also the provided 64k stub file
        for extra in [CORPUS / "sboot_entry_stub_0x0_64k.bin", CORPUS / "sboot_header_0x0_0x400.bin", CORPUS / "sboot_header_0x0_4k.bin"]:
            if extra.exists():
                candidates.append((extra, 0x20, min(0x200, extra.stat().st_size-0x20), f"slice {extra.name} @0x20"))
        # Embedded ELF entries already disasm'd above

    # Also enumerate PE entry stubs if any PE found
    for res in pe_results:
        if res.get("is_pe"):
            # already disasm'd; add to candidates view
            print(f"\n    PE entry stub {res['path']} RVA {res['entry_rva']} disasm already shown above")

    for path, off, sz, label in candidates:
        print(f"\n    ── {label} : {path.name}[0x{off:x}:0x{off+sz:x}] (VA 0x{off:x}) ──")
        for addr, mnem, opstr, bhex in disasm_arm64_entry(path, off, sz, base_va=off):
            print(f"      0x{addr:08x}: {bhex:12}  {mnem:10} {opstr}")
            if addr - off > 0x80 and len(candidates)>1:
                # truncate long dumps after 32 lines per stub for brevity in CLI
                if addr - off > 0x80:
                    remaining = (sz - (addr - off))//4
                    if remaining>0:
                        print(f"      … ({remaining} more instructions, see full report)")
                    break

    print("\n[5] Interpretation ready – see analysis/L001_header_entry_stub/REPORT.md for full annotated report.")
    print("="*78)

if __name__ == "__main__":
    main()
