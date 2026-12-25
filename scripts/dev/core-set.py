"""The images that cover most of what the Linux recordings show: python3 scripts/dev/core-set.py [HOW_MANY] > tests/core-set.txt

A behaviour is a system call with its kind of file, options and outcome. Each line is the image that adds the most behaviours
shared by two or more recorded images, how many it adds, and the share covered so far. Run from the root of the repository."""
import collections, glob, gzip, json, os, re, sys

images = {}
for f in glob.glob("tests/truth/images/*.gz"):
    seen = set()
    for (name, paths, kind, options), outcomes in json.load(gzip.open(f))["calls"]:
        special = tuple(re.sub(r"\d+", "N", p) for p in paths if p.startswith(("/proc/", "/sys/", "/dev/")))
        kind = "file" if kind.startswith("/") else kind
        seen |= {(name, special, kind, json.dumps(options), o) for o in outcomes}
    images[os.path.basename(f)[:-3]] = seen
count = collections.Counter(b for seen in images.values() for b in seen)
shared = {b for b in count if count[b] > 1}
left = set(shared)
print("# image\tnew behaviours\tcovered so far, %%; %d shared behaviours of %d images; written by scripts/dev/core-set.py" % (len(shared), len(images)))
for _ in range(int(sys.argv[1]) if len(sys.argv) > 1 else 40):
    best = max(sorted(images), key=lambda n: len(images[n] & left))
    new = len(images[best] & left)
    left -= images[best]
    print("%s\t%d\t%.1f" % (best, new, 100 * (1 - len(left) / len(shared))))
