# VER Swiss Army Knife

A command-line tool that reads FedRAMP vulnerability files and tells you what needs a look. It is named
after FedRAMP's Vulnerability Evaluation and Reporting (VER) rules, which apply to both 20x and Rev5. It is
an independent project, not affiliated with or endorsed by FedRAMP or GSA.

It works on two kinds of input:

- **FedRAMP vulnerability files** (VDT, AVI and MRH, in JSON): are they valid, do they agree with each
  other, and is anything late or risky?
- **OSCAL files and Nessus scans**: what did the scan find, what belongs in the POA&M, and what goes in
  the monthly report?

It runs offline and never changes its input files.

## Quick Start

You need Python 3.9 or later. There is nothing else to install.

```bash
git clone https://github.com/sam-aydlette/ver-swiss-army-knife.git
cd ver-swiss-army-knife
python3 main.py status docs/templates/fedramp/class-b-pigeon-post/vdt.json docs/templates/fedramp/class-b-pigeon-post/avi.json docs/templates/fedramp/class-b-pigeon-post/mrh.json --class b
```

The last line of output should be `All clear.` On Windows, use `python` in place of `python3`.

## Which Command to Use

Run every command from the top folder of the repository, as `python3 main.py <command> ...`.

| You want to know | You have | Command |
|------------------|----------|---------|
| Are my FedRAMP vulnerability files in order? **Start here.** | VDT, AVI and MRH | `status` |
| Exactly which fields break FedRAMP's schema? | Any of VDT, AVI, MRH | `check` |
| What is each vulnerability, and why does it need a look? | Any of VDT, AVI, MRH | `explain` |
| What hosts, open ports and findings are in a scan? | Nessus scan | `portscheck` |
| Which POA&M items does a scan call for, and when are they due? | OSCAL POA&M and Nessus scan | `generate-poam` |
| How do the inventory, POA&M and scan compare this month? | OSCAL SSP, OSCAL POA&M and Nessus scan | `monthly-report` |

## Commands for FedRAMP Vulnerability Files

These commands take one or more files in any order, and work out which file is which from its contents.

| File | What it holds | Top-level fields that identify it |
|------|---------------|-----------------------------------|
| VDT, Vulnerability Detail Report | Vulnerabilities with activity in the period, except accepted ones | `vulnerabilities`, `reportPeriod` |
| AVI, Accepted Vulnerability Info | Accepted vulnerabilities with activity in the period, and why they were accepted | `acceptedVulnerabilities`, `reportPeriod` |
| MRH, Historical Activity | A snapshot of all active and accepted vulnerabilities | `activeVulnerabilities`, `acceptedVulnerabilities`, `generatedAt` |

`--class` is the service's FedRAMP Certification class: `a`, `b`, `c` or `d`. The three files don't state
it. Look for `certificationClass` in the service's Certification Package Overview, or ask the provider.
Don't guess, because it changes which items count as late.

### `status`: is everything in order?

```bash
python3 main.py status vdt.json avi.json mrh.json --class c
```

- **Files:** at most one of each kind. Give all three for a full answer.
- **`--class`:** optional, but deadlines aren't fully checked without it.
- **Output:** a summary, one line per check, then a verdict:

```
https://notaspreadsheet.example/fedramp/overview.json
As of 2026-12-15: 5 open, 2 accepted, 1 closed

OK    Format     VDT, AVI, MRH follow FedRAMP's schemas
OK    Matching   The files agree with each other
LOOK  Deadlines  1 marked overdue by the provider: DNAS-101
                 3 late but not marked overdue: DNAS-102, DNAS-007, DNAS-105
LOOK  Risk       2 may be reportable as incidents: DNAS-104, DNAS-101
                 1 accepted above N2: DNAS-042
                 1 open more than 192 days, so must be marked accepted: DNAS-007
OK    Details    Every evaluated vulnerability has its details

Needs a look: deadlines, risk. Run explain for the details.
```

Each check gets `OK`, `LOOK` (something needs a look) or `SKIP` (not fully checked):

| Check | `OK` means |
|-------|------------|
| Format | Every file follows FedRAMP's schema |
| Matching | All three files were given, describe the same package and agree with each other |
| Deadlines | Nothing is overdue, past its planned date or planned for after the recommended date |
| Risk | No possible incidents, no accepted vulnerabilities above N2 and nothing open more than 192 days after evaluation |
| Details | Every evaluated or accepted vulnerability has the details needed to judge it |

The verdict is one of these:

| Verdict | Meaning | What to do next |
|---------|---------|-----------------|
| `All clear.` | All five checks are `OK` | Nothing |
| `Needs a look: ...` | At least one check is `LOOK` | If format is named, run `check`. Otherwise run `explain`. |
| `No problems found, but not everything was checked.` | Nothing is `LOOK`, but something is `SKIP` | Add the missing files or `--class` |

An old history file adds a note after the verdict but doesn't change it.

### `check`: what breaks the schema?

```bash
python3 main.py check vdt.json
```

- **Files:** one or more, including several of the same kind.
- **Output:** for each file, `valid` or the number of problems, then one line per problem with its place in
  the file. Items in a list count from 0, so `/vulnerabilities/1/currentRating` is the second
  vulnerability.

`check` looks only at format. A valid file can still hold late or contradictory items, so use `status` too.

### `explain`: what do the files say?

```bash
python3 main.py explain vdt.json avi.json mrh.json --class c
```

- **Files:** at most one of each kind. Every file must pass `check` first.
- **`--class`:** optional. Without it, FedRAMP's recommended dates are left out.
- **Output:** plain text under these headings, leaving out any that are empty except the first: Look at
  first, Other open vulnerabilities, Other accepted vulnerabilities, Closed, Changed, In the history but
  with no activity in the report, Differences between the files, Missing details.

### Sample files

[`docs/templates/fedramp/`](docs/templates/fedramp/README.md) has seven made-up services to try, covering
Class A to Class D, files that disagree and files that are invalid. Its README says what each should show.

## Commands for OSCAL Files and Scans

Each file is named by its own option:

| Option | File |
|--------|------|
| `--scan` | Nessus v2 export (`.nessus` or `.xml`) |
| `--poam` | OSCAL POA&M (`.json`) |
| `--ssp` | OSCAL System Security Plan (`.json`) |

| Command | Required options | Result |
|---------|------------------|--------|
| `portscheck` | `--scan` | Prints hosts, open ports and findings |
| `generate-poam` | `--poam`, `--scan` | Prints the new POA&M items with deadlines. Doesn't change the POA&M file. |
| `monthly-report` | `--ssp`, `--poam`, `--scan` | Writes `reports/monthly_report_YYYYMM.md` in the current folder |

These run as written, on the sample files:

```bash
python3 main.py portscheck --scan docs/templates/scan_example.xml
python3 main.py generate-poam --poam docs/templates/ifa_poam_example.json --scan docs/templates/scan_example.xml
python3 main.py monthly-report --ssp docs/templates/ifa_ssp_example.json --poam docs/templates/ifa_poam_example.json --scan docs/templates/scan_example.xml
```

The SSP and POA&M are the NIST OSCAL "IFA GoodRead" examples. `scan_example.xml` is a hand-written scan of
that system, not the output of a real scan. `ssp_example_2.json` is an SSP for a different system, whose one
inventory item is identified only by an asset-id.

## Exit Codes and Errors

| Exit code | Meaning |
|-----------|---------|
| 0 | The command worked. For `check`, every file is valid. For `status`, the verdict is `All clear.` |
| 1 | An error, a file that fails `check`, or any other `status` verdict |
| 2 | The command line is wrong, such as an unknown command or option |

- Results go to standard output and log messages go to standard error.
- An error prints a line starting with `Error:` on standard output. That tells an error apart from a
  `status` verdict or a `check` result that also exits with 1.
- `explain` exits with 0 even when it finds late or risky items. To gate a script, use `status`.
- `--debug` adds detail to the log messages.

| Error | Fix |
|-------|-----|
| `... is not a FedRAMP VDT, AVI or MRH file` | Check that it has the top-level fields listed above |
| `... doesn't match the VDT schema` | Run `check` on the file and fix each problem |
| `... takes at most one file of each kind` | Run the command once per set of files |
| `Missing required file argument` | Add the option it names |

## How FedRAMP Files Are Judged

The rules come from the FedRAMP Consolidated Rules for 2026, release 2026.11.02.01, and are defined once, in
`core/ver.py`. The schemas are unmodified copies of FedRAMP's files dated 2026-06-24, kept in `core/schemas/`.
[FedRAMP's validator](https://www.fedramp.gov/schemas/validator/) does the same job as `check` in a browser.

- **N-ratings** run from N0 (extremely unlikely to affect agencies) to N5 (debilitating to more than one
  agency).
- **Files are joined** on the provider's tracking ID. When they differ, the newest file is used and the
  difference is listed.
- **Deadlines are judged as of the newest file's date**, not today.
- **Recommended dates** count from detection to evaluation (VER-TFR-EVU), then from evaluation to a lower
  N-rating (VDR-TFR-PVR). These are SHOULD rules. The second count uses the current N-rating and doesn't
  restart after a reduction.
- **Possible incidents** are likely exploitable vulnerabilities that are internet-reachable and above N3
  (VER-TFR-IRI), or not internet-reachable and N5 (VER-TFR-NRI).
- **Open more than 192 days after evaluation** means it must be categorized as accepted (VER-TFR-MAV).
- **"Partially Mitigated" counts as open**, because FedRAMP defines it as still detected and still
  exploitable.
- **Known exploited vulnerabilities aren't identified**, because the files have no field for them. An
  `All clear.` doesn't rule them out.

`status`, `check` and `explain` have been tested only on made-up files, not on a real provider's VDT, AVI or
MRH.

## How Scans and POA&Ms Are Judged

These rules are defined once, in `core/utils.py`, and `portscheck`, `generate-poam` and `monthly-report` use
them.

**Severity follows a fixed order of precedence.** Each finding's severity comes from the first of
these that it has:

1. The scanner's rating: the `severity` number Nessus recorded (0 Info, 1 Low, 2 Medium, 3 High,
   4 Critical).
2. The CVSS v3 base score (0.1-3.9 Low, 4.0-6.9 Medium, 7.0-8.9 High, 9.0-10.0 Critical).
3. The CVSS v2 base score (0.1-3.9 Low, 4.0-6.9 Medium, 7.0-9.9 High, 10.0 Critical).
4. Anything else: the plugin's `risk_factor` text.

Counts, risk levels and deadlines all follow that severity. When a finding's other ratings disagree
with the one used, the output shows them beside it in the same order, for example
`High (scanner; CVSS v3 7.5 High, CVSS v2 5.0 Medium, risk factor Medium)`. When the scanner gave no
rating, the source used is always named, for example `High (CVSS v3 7.5)`.

**Deadlines count from the detection date.**

| Risk level | Scanner severity | Days to remediate |
|------------|------------------|-------------------|
| Critical | 4 | 15 |
| High | 3 | 30 |
| Moderate | 2 | 90 |
| Low | 1 | 180 |

For a finding in a scan, the detection date is the date the host was scanned. For an existing POA&M
item, it is the earliest `collected` date of the observations the item links to.

**Open and late POA&M items.** An OSCAL POA&M item has no status or dates of its own, so they are read
from the risks it links to. An item is open unless all of its risks are `closed`. It is late when
today is past its deadline: the `deadline` on its risk, or, if there is none, the detection date plus
the days allowed for the risk's `impact`. A risk with status `deviation-approved` is still open, but
is listed separately and not counted as late.

**Matching scanned hosts to the inventory.** A scanned host matches an SSP inventory item when they
share any identifier, ignoring case. For the inventory item these are its UUID and its `asset-id`,
`ipv4-address`, `ipv6-address`, `fqdn`, `hostname`, `netbios-name`, `mac-address` and `uri`
properties. For the host they are its name, IP address, FQDN, NetBIOS name and MAC address.

**Not scannable.** An inventory item is left out of scan coverage when it has the property
`is-scanned` set to `no`, or when it is a software entry (it has `software-name`) with no network
identifier.

**CISA KEV findings** are those that carry a `cisa-known-exploited` element, or have "CISA KEV" in
the plugin name.

**Port discrepancies** are reported only for inventory items that list their authorized ports as
`port` properties.

### Not Yet Checked Against a Current Scanner Export

The scan handling was built from a real Nessus export from 2013, Tenable's published export
documentation and plugin pages, and public sample files. It has not been run against an export from
a current Nessus version. Two points in particular are unconfirmed:

- How Nessus marks a finding that is in the CISA KEV catalog. Public sample files use a
  `cisa-known-exploited` element holding a date, and the tool reads that, but none of those samples
  is a real export.
- Which CVSS version the `risk_factor` text follows. This only affects the "other ratings" shown
  beside a severity, not the severity itself.

## Development Guide

### Running the Tests

`pytest` is the only dependency, and only the tests need it.

```bash
python3 -m venv env
source env/bin/activate     # On Windows: env\Scripts\activate
pip install -r requirements.txt
python -m pytest
```

### Architecture Overview

The tool uses an object-oriented architecture with these key components:

1. **FileRequirement Class**
   - Defines file requirements for commands
   - Handles file validation
   - Specifies file types and requirements

2. **Command Class**
   - Base class for all commands
   - Manages command execution
   - Handles file requirements
   - Maps command-line arguments to function parameters

3. **CommandRegistry Class**
   - Manages command registration
   - Provides command lookup
   - Lists available commands

4. **CLIParser Class**
   - Handles command-line interface
   - Manages argument parsing
   - Provides help documentation

### Adding New Commands

The next sections cover commands that take OSCAL files or scans. A command for VDT, AVI and MRH files uses
`VulnerabilityCommand` in main.py instead, and its function takes a list of `Document` objects from
`core/ver.py`. `commands/check.py` is the shortest example.

#### 1. Create Command Module

First, create a new Python file in the `/commands` directory:

```python
# commands/mynewcommand.py

def process_data(input_file):
    """Process the input file and produce output"""
    try:
        # Your command logic here
        print("Processing data...")
    except Exception as e:
        logging.error(f"Error processing data: {str(e)}")
        raise
```

#### 2. Adding a Single-File Command

Add the command to `setup_registry()` in main.py:

```python
# Import your command module
from commands import mynewcommand

# In setup_registry():
new_command = Command(
    name="mynewcommand",
    handler=mynewcommand.process_data,
    description="Description of what the command does"
)

new_command.add_file_requirement(
    FileRequirement(
        name="ssp",           # CLI argument name
        help_text="Path to the SSP file (.json)",
        file_type="json",     # 'json' or 'xml'
        oscal_type="ssp"      # optional: reject files that are not this OSCAL document
    )
)

registry.register(new_command)
```

#### 3. Adding a Multi-File Command

For commands that need multiple input files:

```python
# commands/multifile_command.py
def process_multiple(first_file: Dict[str, Any], second_file: str) -> None:
    """Process multiple input files
    
    Args:
        first_file: Loaded JSON data
        second_file: Path to XML file
    """
    pass

# In setup_registry():
multi_command = Command(
    name="multifile",
    handler=process_multiple,
    description="Process multiple input files"
)

# Add file requirements
multi_command.add_file_requirement(
    FileRequirement("first", "Path to first file (.json)", "json")
)
multi_command.add_file_requirement(
    FileRequirement("second", "Path to second file (.xml)", "xml")
)

# Map CLI arguments to function parameters
multi_command.param_mapping = {
    "first": "first_file",    # Maps --first to first_file parameter
    "second": "second_file"   # Maps --second to second_file parameter
}

registry.register(multi_command)
```

#### 4. Command Implementation Guidelines

When implementing command functions:

1. **Function Parameters**:
   - For single-file commands: Take one parameter for the file content
   - For multi-file commands: Use type hints and descriptive parameter names

2. **Error Handling**:
   - Use try/except blocks for error handling
   - Log errors with appropriate detail
   - Raise exceptions for fatal errors

3. **Output**:
   - Provide clear, formatted output
   - Use logging for debug information
   - Consider using tabulate or similar for table output

### File Requirements

The `FileRequirement` class takes these parameters:

```python
FileRequirement(
    name="argname",     # CLI argument name without --
    help_text="Text shown in --help",
    file_type="json",   # Either 'json' or 'xml'
    required=True,      # Whether the file is required
    oscal_type=None     # 'ssp' or 'poam' to require that OSCAL document type
)
```

### Parameter Mapping

For multi-file commands, map CLI arguments to function parameters:

```python
command.param_mapping = {
    "cli_arg": "function_param",  # Maps --cli-arg to function_param
}
```

The keys are the CLI argument names (without --), and the values are the corresponding function parameter names.

### Best Practices

1. **Command Design**:
   - Keep commands focused on a single responsibility
   - Use descriptive names in kebab-case (e.g., analyze-risks)
   - Provide meaningful help text
   - Follow existing command patterns

2. **File Handling**:
   - Validate input files thoroughly
   - Handle different file formats appropriately
   - Use proper error messages for file issues
   - Consider making files optional when appropriate

3. **Error Handling**:
   - Use appropriate exception types
   - Provide clear error messages
   - Log debugging information
   - Fail gracefully

4. **Testing**:
   - Add tests for new commands
   - Test with various input files
   - Test error conditions
   - Test parameter combinations

5. **Documentation**:
   - Update this README with new commands
   - Include usage examples
   - Document special requirements
   - Keep the command table updated

## License

[MIT](LICENSE). The license doesn't cover the files that come from others: the FedRAMP schemas in
`core/schemas/`, the OSCAL examples in `docs/templates/` (`ifa_*.json` and `ssp_example_2.json`), and the real scan in
`tests/fixtures/`.

## AI Disclosure

Most of the code, and all of the tests, were written with Claude Code (Claude Fable 5.2 and Claude Opus 5.5).
Method, design decisions and review by Sam Aydlette.
