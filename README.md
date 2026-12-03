# Faculty Cabin Finder

A web-based faculty cubicle tracker for a university campus. Students search for a faculty member, see the cabin on a block-and-floor map, sort by walking distance, check whether the teacher is in, and request an appointment. Teachers set their own status and office hours. An admin manages the faculty list.

Built with **Python (Flask)**, **SQLite** and plain **HTML/CSS/JavaScript**. The whole application is one file: `src/faculty_finder.py`.

## Team
Bennett University, B.Tech Computer Science & Engineering. Guide: Mr. Kumar Saurabh.

| Name | Roll no. |
|---|---|
| Yuvraj Chauhan | s24cseu1595 |
| Devansh Srivastava | s24cseu1646 |
| Akshit Ohlyan | s24cseu1620 |
| Shikhar Chauhan | s24cseu1638 |

## Repository contents

| Path | What it is |
|---|---|
| `src/faculty_finder.py` | **Final code**: backend, database set-up and web page in one file |
| `data/faculty_dataset.csv` | The 20-record dummy faculty dataset the app is seeded with |
| `data/train.csv`, `validation.csv`, `test.csv` | **Dataset splits**: 128 labelled search queries split 76 / 26 / 26 (about 60 / 20 / 20) |
| `data/queries_all.csv`, `data/make_dataset.py` | All queries together, and the script that builds and splits them (seed 42) |
| `evaluation/evaluate_search.py`, `results.md` | Runs the real search function on each split and reports the scores |
| `docs/research_paper_ieee.pdf` / `.docx` | Research paper in IEEE format |
| `docs/project_report.pdf` | Project report |
| `docs/presentation.pptx` | Presentation slides |

## Run it

```bash
pip install -r requirements.txt
python src/faculty_finder.py            # open http://127.0.0.1:5000
python src/faculty_finder.py --host 0.0.0.0   # also reachable from phones on the same Wi-Fi
```

The database (`faculty_finder.db`) is created next to the script on the first run, filled with the dummy faculty data.

| Role | Login |
|---|---|
| Student | no login |
| Teacher | faculty ID (for example `F001`) and PIN `1234`; the app asks for a PIN change on first login |
| Admin | `admin` / `admin123` (set `FF_ADMIN_PASS` before the first run to change it) |

Other options: `--reset-db` (start again with dummy data), `--import-csv file.csv` (load real faculty data).

## Features
- Typo-tolerant search (substring match plus Levenshtein edit distance) on name, department, designation and cabin number
- Filters by department, block, floor and live status; sorting by estimated walking distance from a landmark
- Interactive campus map linked to the results
- Teacher login, status (In cabin, Out, In class, On leave) with a note, office hours, appointment approval
- Appointment requests that must fall inside office hours and cannot overlap
- Admin panel with add, edit, delete, PIN reset, CSV import and export, and an audit log
- Hashed PINs, signed login cookies, rate-limited logins, input validation, escaped output

## About the dataset

**There is no machine-learning model in this project, and no external dataset was used.** The faculty records are hand-written dummy data (fictional names, cabins and emails), and the walking distances in the code are assumed values.

Because the search is rule-based, the train / validation / test files hold **labelled search queries** rather than training examples for a model. Each query has the faculty ID(s) that should be found. The queries are generated from the 20 faculty records and split 60 / 20 / 20, stratified by query type:

`full_name`, `first_name`, `surname`, `department`, `cabin`, `cabin_no_hyphen` and `typo_surname` (one spelling mistake in a surname).

The train and validation splits are for developing and checking the matching rules. The test split is kept for the final numbers. No model was trained, so no parameters were fitted on the train split.

## Search evaluation (test split, 26 queries)

| Query type | Queries | Top-1 | Precision | Recall | Exact set |
|---|---|---|---|---|---|
| cabin | 4 | 1.00 | 1.00 | 1.00 | 1.00 |
| cabin_no_hyphen | 4 | 1.00 | 0.18 | 1.00 | 0.00 |
| department | 2 | 1.00 | 1.00 | 1.00 | 1.00 |
| first_name | 4 | 1.00 | 1.00 | 1.00 | 1.00 |
| full_name | 4 | 1.00 | 1.00 | 1.00 | 1.00 |
| surname | 4 | 1.00 | 1.00 | 1.00 | 1.00 |
| typo_surname | 4 | 0.75 | 0.75 | 0.75 | 0.75 |
| **All** | 26 | 0.96 | 0.84 | 0.96 | 0.81 |

Full results for all three splits are in `evaluation/results.md`. Reproduce with `python evaluation/evaluate_search.py`.

**Known weaknesses shown by the evaluation**
- Swapping two letters (for example `Tiwrai`) counts as two edits in Levenshtein distance, so it is missed for short words. A Damerau-Levenshtein variant would fix this.
- A cabin typed without the hyphen (`b102`) finds the right person first, but also returns neighbouring cabins, so precision is low.
- The dataset is tiny and synthetic, so these scores show the search behaves as designed, not how it would perform on real campus data.

## Limitations and future work
Dummy data and assumed distances; status is entered by teachers rather than detected; the Flask development server is not built for many users. Planned: QR codes on cabin doors, automatic presence detection, a scaled floor plan with directions, and real university data.
