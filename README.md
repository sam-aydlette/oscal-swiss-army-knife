# OSCAL Swiss Army Knife

A command-line interface (CLI) tool for analyzing and manipulating OSCAL (Open Security Controls Assessment Language) formatted data along with associated machine-generated security data.

## Prerequisites

- Python 3.9 or later
- Git

The tool itself uses only the Python standard library. `pytest` is needed only to run the tests.

## Installation

```bash
git clone https://github.com/path/to/repo
cd oscal-swiss-army-knife
```

To run the tests:

```bash
python -m venv env
source env/bin/activate  # On Unix/macOS
env\Scripts\activate     # On Windows
pip install -r requirements.txt
python -m pytest
```

## Usage

```bash
python main.py <command> [options]
```

### Available Commands

| Command | Description | Required Files |
|---------|-------------|----------------|
| `portscheck` | Summarizes hosts, open ports and findings in a scan | Scan (.nessus or .xml) |
| `generate-poam` | Lists the POA&M items a scan's findings call for, with deadlines | POA&M (.json), Scan (.nessus or .xml) |
| `monthly-report` | Writes a monthly report comparing the SSP inventory, the POA&M and a scan | SSP (.json), POA&M (.json), Scan (.nessus or .xml) |

Examples:

```bash
python main.py portscheck --scan results.xml      # or: python main.py portscheck results.xml
python main.py generate-poam --poam poam.json --scan results.xml
python main.py monthly-report --ssp ssp.json --poam poam.json --scan results.xml
```

The files in `docs/templates/` are a matching set for trying the commands:

```bash
python main.py monthly-report --ssp docs/templates/ifa_ssp_example.json \
    --poam docs/templates/ifa_poam_example.json --scan docs/templates/scan_example.xml
```

The SSP and POA&M are the NIST OSCAL "IFA GoodRead" examples. `scan_example.xml` is a hand-written
scan of that system in the Nessus v2 export layout, not the output of a real scan. A real export, from
an unrelated system, is kept in `tests/fixtures/` for the tests.

`ssp_example_2.json` is a second SSP, for a different system, whose one inventory item is identified
only by an asset-id. It is there to try the tool on an SSP with a different shape.

`generate-poam` prints the items; it does not change the POA&M file. `monthly-report` writes
`reports/monthly_report_YYYYMM.md` in the current directory.

The exit code is 0 on success and 1 on any error.

### Options

- `--debug`: Enable debug logging
- `--ssp`: Path to System Security Plan file (OSCAL JSON)
- `--poam`: Path to POA&M file (OSCAL JSON)
- `--scan`: Path to scan results file (Nessus v2 export, `.nessus` or `.xml`)

### Rules the Tool Applies

These rules are defined once, in `core/utils.py`, and every command uses them.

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

Licensed under [Creative Commons Attribution 4.0 International License](http://creativecommons.org/licenses/by/4.0/).

![CC BY 4.0](https://img.shields.io/badge/License-CC%20BY%204.0-lightgrey.svg)