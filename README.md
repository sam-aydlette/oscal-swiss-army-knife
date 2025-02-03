# OSCAL Swiss Army Knife

A command-line interface (CLI) tool for analyzing and manipulating OSCAL (Open Security Controls Assessment Language) formatted data along with associated machine-generated security data.

## Prerequisites

- Python 3.x
- Git

## Installation

1. Create and activate a virtual environment:
```bash
python -m venv env
source env/bin/activate  # On Unix/macOS
env\Scripts\activate     # On Windows
```

2. Clone the repository:
```bash
git clone https://github.com/path/to/repo
```

3. Install dependencies:
```bash
pip install -r requirements.txt
```

## Usage

The tool provides various commands for working with OSCAL files and security scan data. 

Basic command syntax:
```bash
python main.py <command> [options]
```

### Command Types

The tool supports two types of commands:

1. Single-file commands
   - Take one input file
   - Can use either named argument or positional argument
   - Example: `python main.py roles --ssp file.json`
   - Alternative: `python main.py roles file.json`

2. Multi-file commands
   - Take multiple input files
   - Must use named arguments
   - Example: `python main.py generate-poam --poam poam.json --scan results.xml`

### Available Commands

| Command | Description | Required Files |
|---------|-------------|----------------|
| `roles` | Lists system roles and responsibilities | SSP (.json) |
| `components` | Lists system inventory components | SSP (.json) |
| `poams` | Lists open Plan of Action & Milestones items | POA&M (.json) |
| `activities` | Lists 3PAO assessment activities | SAP (.json) |
| `security-levels` | Analyzes security impact levels | SSP (.json) |
| `user-privileges` | Lists user roles and privileges | SSP (.json) |
| `implemented-controls` | Analyzes security controls | SSP (.json) |
| `portscheck` | Analyzes open ports from scan | Scan (.xml) |
| `visualize-components` | Generates component visualization | SSP (.json) |
| `generate-poam` | Creates POA&M from scan findings | POA&M (.json), Scan (.xml) |
| `monthly-report` | Creates a monthly report with insights from SSP, POA&M, Inventory and scan data | SSP (.json), POA&M (.json), Inventory (.json), Scan (.xml) |

### Options

- `--debug`: Enable debug logging
- File-specific options:
  - `--ssp`: Path to System Security Plan file
  - `--poam`: Path to POA&M file
  - `--sap`: Path to Security Assessment Plan file
  - `--scan`: Path to scan results file
  - `--inv`: Path to Inventory file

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
        file_type="json"      # 'json' or 'xml'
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
    required=True       # Whether the file is required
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