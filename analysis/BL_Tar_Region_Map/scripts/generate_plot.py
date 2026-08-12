import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import math, collections, os

def entropy(data):
    from collections import Counter
    if not data: return 0
    freq=Counter(data)
    n=len(data)
    return -sum((c/n)*math.log2(c/n) for c in freq.values())

corpus="/workspaces/a266b-re-lab/corpus/BL_Tar_Region_Map"
outdir=os.path.join(corpus,"output")

for fname in ["dtp.bin","fld.bin","up_param.bin"]:
    path=os.path.join(corpus,fname)
    d=open(path,"rb").read()
    block=1024
    offs=[i for i in range(0,len(d),block)]
    ents=[entropy(d[i:i+block]) for i in offs]
    # Also 4096 for comparison
    offs4=[i for i in range(0,len(d),4096)]
    ents4=[entropy(d[i:i+4096]) for i in offs4]
    fig, axes = plt.subplots(2,1, figsize=(12,6), sharex=True)
    axes[0].plot([o/1024 for o in offs], ents, linewidth=0.7)
    axes[0].set_ylabel("entropy 1024B")
    axes[0].set_ylim(0,8)
    axes[0].set_title(f"{fname} entropy (1024B block) vs offset (KB)")
    axes[0].grid(alpha=0.3)
    # Annotate major regions: we can add vertical lines for known offsets
    if fname=="dtp.bin":
        for x,c in [(0,"header"),(2,"strings"),(3,"BUILD_INFO"),(2048,"tail")]:
            pass
    axes[1].plot([o/1024 for o in offs4], ents4, linewidth=0.7, color="orange")
    axes[1].set_ylabel("entropy 4096B")
    axes[1].set_xlabel("offset (KB)")
    axes[1].set_ylim(0,8)
    axes[1].grid(alpha=0.3)
    plt.tight_layout()
    out=os.path.join(outdir, f"entropy_{fname.split('.')[0]}.png")
    plt.savefig(out, dpi=150)
    plt.close()
    print(f"saved {out}")

