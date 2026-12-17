import argparse
import logging
import sys
from typing import Dict, Optional, List, Set
from pathlib import Path
from dataclasses import dataclass
from core import core_functionality
from commands import portscheck, monthly_report
from commands.check import check
from commands.explain import explain
from commands.generate_poam import generate_poam
from commands.status import status
from core.ver import CLASSES, Document, identify

OSCAL_TYPE_NAMES = {"ssp": "SSP", "poam": "POA&M", "sap": "SAP"}

@dataclass
class FileRequirement:
    """Represents a required or optional file argument"""
    name: str
    help_text: str
    file_type: str  # 'json' or 'xml'
    required: bool = True
    oscal_type: Optional[str] = None  # 'ssp' or 'poam' when the file must be that OSCAL document
    
    def validate_path(self, path: Path) -> None:
        """Validate file path meets requirements"""
        if not path.exists():
            raise FileNotFoundError(f"File not found: {path}")
            
        if self.file_type == 'json' and path.suffix.lower() not in ['.json', '.oscal']:
            raise ValueError(f"Invalid file type for {self.name}. Expected JSON file (.json)")
        elif self.file_type == 'xml' and path.suffix.lower() not in ['.xml', '.nessus']:
            raise ValueError(f"Invalid file type for {self.name}. Expected a scan file (.nessus or .xml)")

class Command:
    """Base class for all commands"""
    
    def __init__(self, name: str, handler: callable, description: str):
        self.name = name
        self.handler = handler
        self.description = description
        self.file_requirements: List[FileRequirement] = []
        self.param_mapping: Dict[str, str] = {}
        
    def add_file_requirement(self, req: FileRequirement) -> None:
        """Add a file requirement to the command"""
        self.file_requirements.append(req)
        
    def get_required_files(self) -> List[FileRequirement]:
        """Get list of required file requirements"""
        return [req for req in self.file_requirements if req.required]
        
    def get_optional_files(self) -> List[FileRequirement]:
        """Get list of optional file requirements"""
        return [req for req in self.file_requirements if not req.required]
        
    def validate_args(self, args: argparse.Namespace) -> None:
        """Validate command arguments"""
        for req in self.get_required_files():
            file_path = self._file_path(args, req)
            if not file_path:
                raise ValueError(f"Missing required file argument: --{req.name}\n{req.help_text}")
            req.validate_path(Path(file_path))

    def _file_path(self, args: argparse.Namespace, req: FileRequirement) -> Optional[str]:
        """Path given for a file; the positional file is only used by single-file commands"""
        named = getattr(args, req.name, None)
        if named or len(self.file_requirements) > 1:
            return named
        if len(args.files) > 1:
            raise ValueError(f"{self.name} takes one file")
        return args.files[0] if args.files else None
            
    def execute(self, args: argparse.Namespace) -> int:
        """Execute the command with provided arguments and return the exit code"""
        self.validate_args(args)
        
        # Load files
        files = {}
        for req in self.file_requirements:
            file_path = self._file_path(args, req)
            if file_path:
                # Special handling for scan files in XML format
                if req.file_type == 'xml':
                    files[req.name] = str(Path(file_path).resolve())
                else:
                    data = core_functionality.load_file(file_path)
                    if req.oscal_type and core_functionality.validate_oscal_type(data) != req.oscal_type:
                        raise ValueError(
                            f"--{req.name} expects an OSCAL {OSCAL_TYPE_NAMES[req.oscal_type]} file, "
                            f"but {file_path} is not one"
                        )
                    files[req.name] = data
        
        # Execute handler based on command type
        if len(self.file_requirements) > 1:  # Multi-file command
            # Map file arguments using param_mapping
            mapped_args = {
                param_name: files[arg_name]
                for arg_name, param_name in self.param_mapping.items()
            }
            self.handler(**mapped_args)
        else:  # Single-file command
            self.handler(next(iter(files.values())))
        return 0

class VulnerabilityCommand(Command):
    """A command that takes any of the FedRAMP VDT, AVI and MRH files, in any order"""

    def __init__(self, name: str, handler: callable, description: str, uses_class: bool = False):
        super().__init__(name, handler, description)
        self.uses_class = uses_class

    def execute(self, args: argparse.Namespace) -> int:
        if not args.files:
            raise ValueError(f"{self.name} needs at least one VDT, AVI or MRH file (.json)")
        documents = []
        for file_path in args.files:
            FileRequirement("file", "", "json").validate_path(Path(file_path))
            data = core_functionality.load_json_file(file_path)
            kind = identify(data)
            if kind is None:
                raise ValueError(f"{file_path} is not a FedRAMP VDT, AVI or MRH file")
            documents.append(Document(kind, file_path, data))
        if not self.uses_class:
            return self.handler(documents)
        kinds = [document.label for document in documents]
        if len(set(kinds)) < len(kinds):
            raise ValueError(f"{self.name} takes at most one file of each kind, but got {', '.join(kinds)}")
        return self.handler(documents, args.service_class)

class CommandRegistry:
    """Registry and manager for all available commands"""
    
    def __init__(self):
        self.commands: Dict[str, Command] = {}
        
    def register(self, command: Command) -> None:
        """Register a new command"""
        self.commands[command.name] = command
        
    def get_command(self, name: str) -> Optional[Command]:
        """Get registered command by name"""
        return self.commands.get(name)
        
    def list_commands(self) -> List[str]:
        """List all registered command names"""
        return list(self.commands.keys())

class CLIParser:
    """Handles command line argument parsing"""
    
    def __init__(self, registry: CommandRegistry):
        self.registry = registry
        
    def setup_parser(self) -> argparse.ArgumentParser:
        """Set up command line argument parser"""
        parser = argparse.ArgumentParser(
            description="VER Swiss Army Knife: checks and explains FedRAMP vulnerability files, OSCAL files and scans",
            usage="%(prog)s command [options]"
        )
        
        # Add command argument
        parser.add_argument(
            "command",
            choices=self.registry.list_commands(),
            help="Command to execute"
        )
        
        # Create file arguments group
        file_args = parser.add_argument_group('file arguments')
        
        # Add common file arguments
        seen_args: Set[str] = set()
        for command in self.registry.commands.values():
            for req in command.file_requirements:
                if req.name not in seen_args:
                    file_args.add_argument(
                        f"--{req.name}",
                        help=req.help_text
                    )
                    seen_args.add(req.name)
        
        # Add positional file argument for simple commands
        file_args.add_argument(
            "files",
            nargs="*",
            metavar="file",
            help="Scan file for portscheck; VDT, AVI and MRH files for status, check and explain"
        )

        parser.add_argument(
            "--class",
            dest="service_class",
            type=str.lower,
            choices=CLASSES,
            help="FedRAMP Certification class, used by status and explain for the recommended dates"
        )
        
        # Add debug option
        parser.add_argument(
            "--debug",
            action="store_true",
            help="Enable debug logging"
        )
        
        return parser

def setup_registry() -> CommandRegistry:
    """Set up command registry with all available commands"""
    registry = CommandRegistry()
    
    # Register single-file commands
    portscheck_command = Command("portscheck", portscheck.portscheck, "Analyze ports from scan results")
    portscheck_command.add_file_requirement(
        FileRequirement("scan", "Path to the scan file (.nessus or .xml)", "xml")
    )
    registry.register(portscheck_command)
    
    # Register multi-file commands
    generate_poam_command = Command("generate-poam", generate_poam, "Generate POA&M from scan findings")
    generate_poam_command.add_file_requirement(
        FileRequirement("poam", "Path to the POA&M file (.json)", "json", oscal_type="poam")
    )
    generate_poam_command.add_file_requirement(
        FileRequirement("scan", "Path to the scan file (.nessus or .xml)", "xml")
    )
    # Map CLI argument names to function parameter names
    generate_poam_command.param_mapping = {
        "poam": "oscal_file",
        "scan": "scan_file"
    }
    registry.register(generate_poam_command)
    
    # Register monthly report command
    monthly_report_command = Command(
        "monthly-report",
        monthly_report.generate_monthly_report,
        "Generate monthly security report from SSP, POA&M and scan data"
    )

    # Add file requirements
    monthly_report_command.add_file_requirement(
        FileRequirement(
            "ssp",
            "Path to the System Security Plan file (.json)",
            "json",
            oscal_type="ssp"
        )
    )

    monthly_report_command.add_file_requirement(
        FileRequirement(
            "poam",
            "Path to the POA&M file (.json)",
            "json",
            oscal_type="poam"
        )
    )

    monthly_report_command.add_file_requirement(
        FileRequirement(
            "scan",
            "Path to the scan file (.nessus or .xml)",
            "xml"
        )
    )

    # Map CLI arguments to function parameters
    monthly_report_command.param_mapping = {
        "ssp": "ssp_file",
        "poam": "poam_file", 
        "scan": "scan_file_path"
    }

    registry.register(monthly_report_command)

    # Commands for the FedRAMP vulnerability files
    registry.register(VulnerabilityCommand(
        "status", status, "Show at a glance whether VDT, AVI and MRH files are in order", uses_class=True))
    registry.register(VulnerabilityCommand("check", check, "Check VDT, AVI and MRH files against FedRAMP's schemas"))
    registry.register(VulnerabilityCommand(
        "explain", explain, "Explain VDT, AVI and MRH files in plain words", uses_class=True))
    
    return registry

def main(argv: Optional[List[str]] = None) -> int:
    """Run the CLI. Returns 0 on success and 1 on error."""
    # Set up logging
    logging.basicConfig(level=logging.INFO)
    
    try:
        # Set up registry and parser
        registry = setup_registry()
        parser = CLIParser(registry).setup_parser()
        
        # Parse arguments
        args = parser.parse_intermixed_args(argv)  # options may go between files
        
        if args.debug:
            logging.getLogger().setLevel(logging.DEBUG)
        
        # Get and execute command
        command = registry.get_command(args.command)
        if not command:
            print(f"Command {args.command} not found")
            return 1

        return command.execute(args)

    except Exception as e:
        logging.error(f"Error processing command: {str(e)}")
        logging.debug("Exception details:", exc_info=True)
        print(f"Error: {str(e)}")
        return 1

if __name__ == "__main__":
    sys.exit(main())
