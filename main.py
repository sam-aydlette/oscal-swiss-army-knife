import argparse
import logging
from typing import Dict, Any, Optional, List, Set
from pathlib import Path
from dataclasses import dataclass
from core import core_functionality
from commands import (
    roles, 
    components, 
    poams, 
    activities, 
    portscheck, 
    implemented_controls, 
    security_levels, 
    user_privileges,
    visualize_components,
    monthly_report
)
from commands.generate_poam import generate_poam

@dataclass
class FileRequirement:
    """Represents a required or optional file argument"""
    name: str
    help_text: str
    file_type: str  # 'json' or 'xml'
    required: bool = True
    
    def validate_path(self, path: Path) -> None:
        """Validate file path meets requirements"""
        if not path.exists():
            raise FileNotFoundError(f"File not found: {path}")
            
        if self.file_type == 'json' and path.suffix.lower() not in ['.json', '.oscal']:
            raise ValueError(f"Invalid file type for {self.name}. Expected JSON file (.json)")
        elif self.file_type == 'xml' and path.suffix.lower() != '.xml':
            raise ValueError(f"Invalid file type for {self.name}. Expected XML file (.xml)")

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
            file_path = getattr(args, req.name, None) or args.file
            if not file_path:
                raise ValueError(f"Missing required file argument: {req.name}\n{req.help_text}")
            req.validate_path(Path(file_path))
            
    def execute(self, args: argparse.Namespace) -> None:
        """Execute the command with provided arguments"""
        self.validate_args(args)
        
        # Load files
        files = {}
        for req in self.file_requirements:
            file_path = getattr(args, req.name, None) or args.file
            if file_path:
                # Special handling for scan files in XML format
                if req.file_type == 'xml':
                    files[req.name] = str(Path(file_path).resolve())
                else:
                    files[req.name] = core_functionality.load_file(file_path)
        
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
            description="OSCAL Swiss Army Knife",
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
            "file",
            nargs="?",
            help="Primary input file for the command"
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
    ssp_command = Command("roles", roles.list_roles, "List system roles and responsibilities")
    ssp_command.add_file_requirement(
        FileRequirement("ssp", "Path to the SSP file (.json)", "json")
    )
    registry.register(ssp_command)
    
    components_command = Command("components", components.list_components, "List system components")
    components_command.add_file_requirement(
        FileRequirement("ssp", "Path to the SSP file (.json)", "json")
    )
    registry.register(components_command)
    
    poams_command = Command("poams", poams.list_poams, "List POA&M items")
    poams_command.add_file_requirement(
        FileRequirement("poam", "Path to the POA&M file (.json)", "json")
    )
    registry.register(poams_command)
    
    activities_command = Command("activities", activities.list_activities, "List assessment activities")
    activities_command.add_file_requirement(
        FileRequirement("sap", "Path to the Security Assessment Plan file (.json)", "json")
    )
    registry.register(activities_command)
    
    security_levels_command = Command("security-levels", security_levels.analyze_security_levels, 
                                    "Analyze security impact levels")
    security_levels_command.add_file_requirement(
        FileRequirement("ssp", "Path to the SSP file (.json)", "json")
    )
    registry.register(security_levels_command)
    
    user_privileges_command = Command("user-privileges", user_privileges.analyze_user_privileges,
                                    "Analyze user privileges")
    user_privileges_command.add_file_requirement(
        FileRequirement("ssp", "Path to the SSP file (.json)", "json")
    )
    registry.register(user_privileges_command)
    
    implemented_controls_command = Command("implemented-controls", implemented_controls.analyze_implemented_controls,
                                        "Analyze implemented controls")
    implemented_controls_command.add_file_requirement(
        FileRequirement("ssp", "Path to the SSP file (.json)", "json")
    )
    registry.register(implemented_controls_command)
    
    portscheck_command = Command("portscheck", portscheck.portscheck, "Analyze ports from scan results")
    portscheck_command.add_file_requirement(
        FileRequirement("scan", "Path to the scan XML file (.xml)", "xml")
    )
    registry.register(portscheck_command)
    
    visualize_command = Command("visualize-components", visualize_components.visualize_components,
                               "Visualize system components")
    visualize_command.add_file_requirement(
        FileRequirement("ssp", "Path to the SSP file (.json)", "json")
    )
    registry.register(visualize_command)
    
    # Register multi-file commands
    generate_poam_command = Command("generate-poam", generate_poam, "Generate POA&M from scan findings")
    generate_poam_command.add_file_requirement(
        FileRequirement("poam", "Path to the POA&M file (.json)", "json")
    )
    generate_poam_command.add_file_requirement(
        FileRequirement("scan", "Path to the scan file (.xml)", "xml")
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
            "json"
        )
    )

    monthly_report_command.add_file_requirement(
        FileRequirement(
            "poam",
            "Path to the POA&M file (.json)",
            "json"
        )
    )

    monthly_report_command.add_file_requirement(
        FileRequirement(
            "scan",
            "Path to the scan results file (.xml)",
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
    
    return registry

def main():
    # Set up logging
    logging.basicConfig(level=logging.INFO)
    
    try:
        # Set up registry and parser
        registry = setup_registry()
        parser = CLIParser(registry).setup_parser()
        
        # Parse arguments
        args = parser.parse_args()
        
        if args.debug:
            logging.getLogger().setLevel(logging.DEBUG)
        
        # Get and execute command
        command = registry.get_command(args.command)
        if not command:
            print(f"Command {args.command} not found")
            return
            
        command.execute(args)
            
    except Exception as e:
        logging.error(f"Error processing command: {str(e)}")
        logging.debug("Exception details:", exc_info=True)
        print(f"Error: {str(e)}")

if __name__ == "__main__":
    main()