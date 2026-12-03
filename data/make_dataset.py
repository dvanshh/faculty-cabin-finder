"""Build the labelled search-query dataset and split it into train / validation / test.

Reads  data/faculty_dataset.csv  (20 dummy faculty records)
Writes data/queries_all.csv, data/train.csv, data/validation.csv, data/test.csv

Each row: query_id, query, query_type, expected_ids  (faculty IDs separated by ';').
The split is 60/20/20, stratified by query type, with a fixed random seed (42).
Run:  python data/make_dataset.py
"""
import csv
import random
from collections import defaultdict
from pathlib import Path

DATA = Path(__file__).resolve().parent
SEED = 42


def typo(word: str, i: int) -> str:
    """One deterministic spelling mistake: delete, swap or replace the middle letter."""
    m = len(word) // 2
    op = i % 3
    if op == 0:
        return word[:m] + word[m + 1:]
    if op == 1:
        return word[:m] + word[m + 1] + word[m] + word[m + 2:]
    return word[:m] + "x" + word[m + 1:]


def main() -> None:
    with open(DATA / "faculty_dataset.csv", newline="") as fh:
        faculty = list(csv.DictReader(fh))
    strip = lambda n: n.split(" ", 1)[1]            # drop Dr./Mr./Ms.
    by = lambda key: _group(faculty, key)
    by_first = by(lambda f: strip(f["name"]).split()[0].lower())
    by_last = by(lambda f: strip(f["name"]).split()[-1].lower())
    by_dept = by(lambda f: f["dept"])

    rows = []
    for i, f in enumerate(faculty):
        first, last = strip(f["name"]).split()[0], strip(f["name"]).split()[-1]
        rows.append((strip(f["name"]), "full_name", [f["id"]]))
        rows.append((first, "first_name", by_first[first.lower()]))
        rows.append((last, "surname", by_last[last.lower()]))
        rows.append((f["cabin"], "cabin", [f["id"]]))
        rows.append((f["cabin"].replace("-", "").lower(), "cabin_no_hyphen", [f["id"]]))
        if len(last) >= 4:
            rows.append((typo(last, i), "typo_surname", by_last[last.lower()]))
    for dept, ids in by_dept.items():
        rows.append((dept, "department", ids))

    groups = defaultdict(list)
    for q in rows:
        groups[q[1]].append(q)
    rng = random.Random(SEED)
    split = {"train": [], "validation": [], "test": []}
    for qtype in sorted(groups):
        items = groups[qtype]
        rng.shuffle(items)
        n_train, n_val = round(0.6 * len(items)), round(0.2 * len(items))
        split["train"] += items[:n_train]
        split["validation"] += items[n_train:n_train + n_val]
        split["test"] += items[n_train + n_val:]

    def write(name, items):
        with open(DATA / name, "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["query_id", "query", "query_type", "expected_ids"])
            for n, (q, t, ids) in enumerate(items, 1):
                w.writerow([f"{name[:2].upper()}{n:03d}", q, t, ";".join(ids)])

    write("queries_all.csv", [q for s in split.values() for q in s])
    for name, items in split.items():
        write(f"{name}.csv", items)
        print(f"{name}: {len(items)} queries")


def _group(faculty, key):
    g = defaultdict(list)
    for f in faculty:
        g[key(f)].append(f["id"])
    return g


if __name__ == "__main__":
    main()
