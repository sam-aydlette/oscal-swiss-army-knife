# FedRAMP Sample Files

Seven made-up services for trying `status`, `check` and `explain`. None of the companies, vulnerabilities,
pigeons or cats are real.

Each folder holds five files that describe the same service:

| File | What it is | Read by this tool |
|------|------------|-------------------|
| `vdt.json` | Vulnerability Detail Report | Yes |
| `avi.json` | Accepted Vulnerability Info | Yes |
| `mrh.json` | Historical Activity | Yes |
| `overview.json` | Certification Package Overview, which states the class | No |
| `sdr.json` | Security Decision Record | No |

The Security Decision Records cover only a few rules each. A real one answers every rule that applies.
To check an `overview.json` or `sdr.json`, use
[FedRAMP's validator](https://www.fedramp.gov/schemas/validator/).

## Running Them

From the top of the repository, in bash or zsh:

```bash
S=docs/templates/fedramp
python3 main.py status $S/class-a-sourdough/{vdt,avi,mrh}.json --class a
python3 main.py check $S/class-a-sourdough/{vdt,avi,mrh}.json
python3 main.py explain $S/class-a-sourdough/{vdt,avi,mrh}.json --class a
```

## What to Expect

`status` says "All clear" for `class-b-pigeon-post` and `class-c-null-island`, and "Needs a look" for the
rest.

| Folder | Class | `check` | `explain` should show |
|--------|-------|---------|-----------------------|
| `class-a-sourdough` | A | Valid | `DOUGH-2` is 6 days late for evaluation. The history is older than the report, so the report is used, and `DOUGH-3` isn't called missing. |
| `class-b-pigeon-post` | B | Valid | Nothing to look at first. Every final disposition appears once, and the "Partially Mitigated" one is still open. |
| `class-c-not-a-spreadsheet` | C | Valid | Six items to look at first: overdue, late but not marked overdue, late for evaluation, open more than 192 days, two possible incidents, and an accepted N4. |
| `class-c-null-island` | C | Valid | Nothing at all. Every list is empty. |
| `class-d-schrodingers-backup` | D | Valid | Deadlines in hours. `CAT-9` has 4 hours left of its 12 and `CAT-8` is 6 hours late. |
| `mismatch-two-truths` | C | Valid | A warning about different packages, and five differences between the files, `TTL-2` to `TTL-6`. |
| `invalid-murphys-lawn` | B | 10, 1 and 2 problems, exit code 1 | An error that says to run `check`. |

More to try:

- **The same files under another class.** Run `class-c-not-a-spreadsheet` with `--class b`, and
  `DNAS-102` is no longer late.
- **Files from two services.** Give `class-b-pigeon-post/vdt.json` and
  `class-d-schrodingers-backup/mrh.json` together. `explain` warns that the packages differ.
- **One file alone**, or without `--class`.

Deadlines are judged as of the newest file, so they don't change over time. Only the "days ago" line for
the history does, along with the note that it should have been updated by now.
